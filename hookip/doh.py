"""DNS resolution: DNS-over-HTTPS with a hand-driven, fragmented TLS
handshake (so DoH itself cannot be SNI-blocked), falling back to
DNS-over-TCP, DNS-over-UDP and finally the system resolver.

WHERE A LOOKUP GOES (the one map; every stage is a method below):

    resolve()                 cache + in-flight coalescing
      _lookup_uncached()      the chain, in stages:
        per-domain bypass     a host that proved split-horizon on THIS
                              network skips DoH for 15 min
        _via_doh()            DoH (hedged, two-resolver vote for NXDOMAIN)
        _via_tcp_dns()        plaintext TCP, second opinion, two votes
        _via_udp_dns()        plaintext UDP (0x20 case randomisation)
        _via_system()         the OS resolver (split horizon / LAN names)
        _plain_usable()       drop a filter/poison value a plaintext leg
                              answered with and ASK THE NEXT TRANSPORT
                              (one filtered leg must not refuse the name)
        _vet_answers()        the final anti-rebinding/sinkhole/spoof guard
        _cross_type_fallback() the other record type (A <-> AAAA)
        _serve_stale()        RFC-8767-style last answer while DoH is down
        _stamp_negative()     an evidence-gated negative cache entry
A plaintext answer is NEVER silent while secure DNS is enabled: it warns,
degrades the dashboard badge and is cached for _PLAINTEXT_TTL_CAP seconds.
The source kind is normalised by _plain_source_kind() (`udp:<server>` is
still UDP) - never compare a raw source label to "udp".
"""
from __future__ import annotations

import datetime
import ipaddress
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
from collections.abc import Mapping
from typing import Any

from . import dnsmsg
from .perf import profile

RESOLVERS = [
    ("Cloudflare", "cloudflare-dns.com", "1.1.1.1"),
    ("Google", "dns.google", "8.8.8.8"),
    ("AdGuard", "dns.adguard-dns.com", "94.140.14.14"),
    ("ControlD", "freedns.controld.com", "76.76.2.11"),
    ("DNS.SB", "dns.sb", "185.222.222.222"),
]
# PLAINTEXT LAST-RESORT SERVERS: the well-known anycast IPs are the
# filtered ones (Cisco Umbrella deployments block them wholesale), so the
# list now also carries the SECONDARY anycast address of each provider and
# a second independent operator. A network that allows 1.0.0.1 but not
# 1.1.1.1, or 8.8.4.4 but not 8.8.8.8, is exactly the blocklist-gap case
# this fallback exists for.
TCP_DNS_FALLBACKS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                      "9.9.9.9", "149.112.112.112", "94.140.14.14",
                      "185.222.222.222"]
UDP_DNS_LAST_RESORT = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"]

# ALTERNATE resolver IPs, tried when the resolver's PRIMARY IP cannot be
# CONNECTED to (connect-phase failure only). Managed/filtered networks —
# Cisco Umbrella deployments are the classic case — block the WELL-KNOWN
# resolver IPs at the firewall (1.1.1.1, 8.8.8.8, 9.9.9.9...) while the
# providers' secondary anycast IPs are still reachable. Same provider,
# same certificate, same answers — only the address changes.
RESOLVER_ALTS = {
    "Cloudflare": ["1.0.0.1"],
    "Google": ["8.8.4.4"],
    "AdGuard": ["94.140.15.15"],
    "ControlD": ["76.76.10.11"],
    "DNS.SB": ["45.11.45.11"],
}

SINKHOLE_ADDRESSES = {"0.0.0.0", "::"}

# DNS messages cannot exceed 65535 bytes (the 2-byte wire length). A DoH
# server claiming/streaming more is not a DNS answer; cap before the
# accumulated body can grow unbounded in RAM (a compromised edge could
# otherwise keep a handler thread feeding memory until the deadline).
_MAX_DNS_BODY = 65535
# Adaptive tuner override for the DNS cache caps: (cache_cap, neg_cap) or
# None. Set by perf.apply_limits() when the machine is under load; the
# resolver clamps its own caps to this pair so a tightened profile really
# frees memory. Reset to None when the tuner restores the base limits.
_PROFILE_CAP_OVERRIDE = None


def _set_cached_profile_caps(cache_cap, neg_cache_cap=None):
    """Module-level override from perf.Profile.apply_limits (best effort).

    Passing None (or 0) clears the override - the profile restored its
    base limits and the resolver's own profile() reads are authoritative
    again."""
    global _PROFILE_CAP_OVERRIDE
    try:
        if cache_cap is None:
            _PROFILE_CAP_OVERRIDE = None
            return
        c = int(cache_cap or 0)
        if c <= 0:
            _PROFILE_CAP_OVERRIDE = None
            return
        n = int(neg_cache_cap or c)
        _PROFILE_CAP_OVERRIDE = (c, max(1, n))
    except Exception:
        pass

# DNS-FILTER BLOCK PAGES: managed networks (Cisco Umbrella / OpenDNS are
# the overwhelming majority on school and corporate laptops) answer every
# blocked name with one of THEIR OWN web-server IPs, so the blocked
# destination 'resolves' and the app's TLS to it fails with a confusing
# error. Those IPs are Cisco-owned filter infrastructure, never real
# destinations — detecting them gives an HONEST verdict instead of a
# cached 5-minute answer to a web server nobody asked for.
_FILTER_BLOCK_NETS = (
    ipaddress.ip_network("146.112.0.0/16"),    # Cisco Umbrella block pages
    ipaddress.ip_network("208.67.0.0/16"),     # OpenDNS resolvers+redirect
    ipaddress.ip_network("67.215.65.128/25"),  # OpenDNS hit-nxdomain
    ipaddress.ip_network("2620:119:35::35/128"),  # Umbrella IPv6 page
)


_FILTER_BLOCK_NAMES = (
    "block.opendns.com", "blocked.opendns.com",
    "blockpage.opendns.com", "sinkhole.opendns.com",
)


def is_filter_blockpage_name(name):
    """A CNAME target that is the filter product's block page even when
    the resolver omitted the A record (or answered NXDOMAIN for it)."""
    n = str(name or "").rstrip(".").lower()
    return any(n == x or n.endswith("." + x)
               for x in _FILTER_BLOCK_NAMES)


# FILTERING DNS PROVIDERS: a machine whose interface DNS is one of these
# is on Cisco Umbrella / OpenDNS (school/corporate). Secure DNS bypasses
# them; when DoH is down the plaintext fallback will be filtered, and the
# user must be told instead of seeing a generic "site refused".
_FILTER_DNS_NETS = (
    ipaddress.ip_network("208.67.0.0/16"),
    ipaddress.ip_network("146.112.0.0/16"),
    ipaddress.ip_network("2620:119::/32"),
)


def is_filter_dns_server(ip):
    """True for Cisco Umbrella / OpenDNS resolver addresses."""
    try:
        a = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    return any(a in net for net in _FILTER_DNS_NETS)


def is_filter_blockpage(ip):
    """True for the block-page / redirect IPs of DNS filtering products
    (Cisco Umbrella, OpenDNS): an answer from these is the network's
    'you are blocked' page, not a real destination."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in net for net in _FILTER_BLOCK_NETS)


# FILTERING-PRODUCT PROFILES: the address ranges that are a product's OWN
# infrastructure, so a machine whose DNS points into one of them is
# CONFIGURED for that filter even before it answers with a block page. The
# hook here is never "bypass the filter" - a filter that owns the device
# cannot be bypassed from a standard account - it is to NAME it, so a
# blocked site is never reported as a broken one.
#   nextdns   : 45.90.28.0/24 and 45.90.30.0/24 (Ultralow/anycast).
#   controld  : 76.76.2.0/24 and 76.76.10.0/24 (freedns.controld.com).
# GoGuardian, Lightspeed, Linewize and Securly are NOT identifiable by
# address: they return their block page from ordinary CDN/hosting space
# (Google/Cloudflare/AWS), so these devices are recognised by the
# interception and block-page SIGNALS instead, never by a guessed range.
_KNOWN_FILTER_NETS = {
    "NextDNS": (ipaddress.ip_network("45.90.28.0/24"),
                ipaddress.ip_network("45.90.30.0/24"),
                ipaddress.ip_network("2a07:a8c0::/32"),
                ipaddress.ip_network("2a07:a8c1::/32")),
    "ControlD": (ipaddress.ip_network("76.76.2.0/24"),
                 ipaddress.ip_network("76.76.10.0/24")),
}

# A FILTERING SERVICE, AS OPPOSED TO A PROVIDER. _KNOWN_FILTER_NETS names
# the provider a device is CONFIGURED for; this is the narrower set whose
# answers may never be treated as the network's own authority. They differ
# for ControlD: HookIP ships freedns.controld.com (76.76.2.0/24 and
# 76.76.10.0/24) as a trusted DoH resolver - trojan-free plain anycast -
# while its FILTERING service answers from 76.76.3.0/24 and 76.76.11.0/24.
# Treating the shipped resolver as a filter made one range two
# contradictory things at once.
_FILTERING_NETS = (
    ipaddress.ip_network("45.90.28.0/24"),      # NextDNS
    ipaddress.ip_network("45.90.30.0/24"),
    ipaddress.ip_network("2a07:a8c0::/32"),
    ipaddress.ip_network("2a07:a8c1::/32"),
    ipaddress.ip_network("76.76.3.0/24"),       # ControlD filtering
    ipaddress.ip_network("76.76.11.0/24"),
    ipaddress.ip_network("208.67.0.0/16"),      # Cisco Umbrella/OpenDNS
    ipaddress.ip_network("146.112.0.0/16"),
    ipaddress.ip_network("2620:119::/32"),
)


def is_filtering_range(ip):
    """True for a resolver whose RANGE belongs to a filtering service.

    DELIBERATELY WIDER than _is_filtering_resolver(): it also covers the
    control-plane answers an Umbrella/OpenDNS endpoint gives to its OWN
    anycast addresses (208.67.222.222 is persistently the LAN router's
    address, 208.67.222.220 is a hit-nxdomain page, 2620:119:35::35 has a
    CNAME onto blocked.opendns.com).

    WHICH SET IS READ WHERE (they used to be one set, and the callers
    disagreed about the same address):
      - is_filtering_range(): "is this DEVICE configured for a filter?" -
        the position classifier, the Start notice and Diagnostics. True
        for a NextDNS/Umbrella/OpenDNS device.
      - _is_filtering_resolver(): "may an ANSWER from here be treated as
        the LAN's own authority?" - the split-horizon rule only. NextDNS
        and Umbrella/OpenDNS are internet resolvers, never a LAN, so
        their answers may not mint a per-domain secure-DNS bypass. It is
        narrower on purpose: ControlD's freedns.controld.com address that
        HookIP itself ships (76.76.2.0/24, 76.76.10.0/24) is trustworthy
        and must not be refused as an authority.
    """
    try:
        a = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    return any(a in net for net in _FILTERING_NETS)


def _is_filtering_resolver(ip):
    """True for a resolver whose answers are a FILTER's, not a LAN's."""
    return is_filtering_range(ip)


# IPv6 anycast ranges, by product (the profiles above are IPv4-only, so an
# IPv6-configured device used to be detected and left nameless).
_PRODUCT_V6 = (
    ("NextDNS", ipaddress.ip_network("2a07:a8c0::/32")),
    ("NextDNS", ipaddress.ip_network("2a07:a8c1::/32")),
    ("Cisco Umbrella/OpenDNS", ipaddress.ip_network("2620:119::/32")),
)
_FILTERING_SERVICE_V4 = (
    ("ControlD", ipaddress.ip_network("76.76.3.0/24")),     # filtering
    ("ControlD", ipaddress.ip_network("76.76.11.0/24")),
)


def filter_product_of(ip):
    """'NextDNS' | 'ControlD' | 'Cisco Umbrella/OpenDNS' for a filter
    resolver address, else ''.

    ONE naming function. The rule is the same one the detection uses:
    every range in _FILTERING_NETS has exactly one owner, so a device is
    never "detected but nameless". (It used to skip everything outside
    the two provider profiles, so an Umbrella/OpenDNS device - the
    classic school/work filter - and NextDNS over IPv6 were detected
    and unnamed; the callers then fell back to GUESSING "Cisco
    Umbrella/OpenDNS" for every unknown product, which is how a NextDNS
    device could be labelled OpenDNS.)
    """
    try:
        a = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return ""
    for label, nets in _KNOWN_FILTER_NETS.items():
        if any(a in net for net in nets):
            return label
    for label, net in _PRODUCT_V6:
        if a in net:
            return label
    for label, net in _FILTERING_SERVICE_V4:
        if a in net:
            return label
    if any(a in net for net in _FILTER_DNS_NETS):
        return "Cisco Umbrella/OpenDNS"
    return ""

# WHAT A FILTER PRODUCT'S RESOLVER IS CALLED when it is not a known range
# (a school's own box, a GoGuardian/Lightspeed/Securly resolver). These
# products answer from ordinary hosting space, so they are never guessed
# by address - the label only ever reaches a sentence that says "filter"
# and never a product name HookIP cannot prove.
GENERIC_FILTER = "DNS filter"

# ----------------------------------------------------------------------
# WHERE THE FILTER SITS: the position of a detected filter in this
# machine's DNS path. "A filter was detected" is not actionable by itself;
# "the filter IS your DNS server" or "your router forwards to one" or "an
# on-path box rewrites the answers" decide whether secure DNS helps, what
# can be bypassed at all, and what the user must ask an admin for.
#
#   device    the filter's resolver is CONFIGURED on an interface (a
#             registry fact, not an inference) - the device's own DNS
#             server forwards to a filtering service.
#   policy    Windows' own resolver is overridden by a Name Resolution
#             Policy Table (NRPT) rule or by the system DoH policy.
#             Windows answers chosen names itself, HookIP never sees them.
#   upstream  the local DNS server is not a known filter, and this
#             session's plaintext answers came back rewritten (a block
#             page, a learned block-page address, or a sinkhole). The
#             filter is BEHIND the router/gateway - the common
#             GoGuardian/Lightspeed/Securly deployment.
#   onpath    the filter answers ABOUT ITSELF for its own name: a known
#             filter address whose reverse name is the filter's block page
#             (an OpenDNS hit-nxdomain page). This is the only
#             configuration in which HookIP can prove interception from
#             a registry read alone.
# Threading: POS_CHECK calls plaintext DNS (<= 3 s) - never the UI thread.
POS_DEVICE = "device"
POS_POLICY = "policy"
POS_UPSTREAM = "upstream"
POS_ONPATH = "onpath"
POS_NONE = "none"
POS_UNKNOWN = "unknown"     # the detection itself could not read the machine


def _ip_kind(server):
    """'loopback' | 'private' | 'public' | 'invalid' for a resolver."""
    try:
        a = ipaddress.ip_address(str(server).strip("[]%").split("%")[0])
    except ValueError:
        return "invalid"
    if a.is_loopback:
        return "loopback"
    if a.is_private or a.is_link_local:
        return "private"
    return "public"


def _reverse_name(server):
    """The name a resolver must say for ITSELF (the DNS self-name probe).

    PTR 1.1.1.1 = one.one.one.one is AUTHENTICATED. When a resolver hands
    back its own PRODUCT instead, it answered about the filter, not about
    the address - the classic Cisco Umbrella/OpenDNS hit-nxdomain page
    ("208.67.222.222" -> a name under blocked.opendns.com).
    IPv4 reverse names are octets reversed plus .in-addr.arpa; IPv6
    (unused by the probe) would be nibbles reversed plus .ip6.arpa."""
    try:
        a = ipaddress.ip_address(str(server).strip("[]%").split("%")[0])
    except ValueError:
        return ""
    if a.version == 4:
        return ".".join(reversed(str(a).split("."))) + ".in-addr.arpa"
    full = a.exploded.replace(":", "")
    return ".".join(reversed(full)) + ".ip6.arpa"


# reverse-probe budget: one plaintext PTR per server, capped, so a Start
# notice can never stall on a dead resolver
_POS_PROBE_TIMEOUT = 2.5
_POS_PROBE_KINDS = ("blockpage", "sinkhole")


def filter_position(servers, nrpt=None, system_doh="", intercepted=False,
                    probe=None, block_ips=None):
    """Where a detected filter sits (see POS_* above).

    Reads only its arguments plus the filter tables - except `probe`, an
    INJECTED callable (`None` disables network use).

    `probe(server) -> (kind, ips) | None` says whether ONE public resolver
    told HookIP about itself instead of its own PTR name; `None` means it
    did not answer (ignored - a failing probe is never an error). For a
    server the mapping does not cover, the answer is "not measured yet",
    NEVER a measurement: a memo is what a background worker has already
    found.
    `block_ips` are the block-page addresses this session already proved
    (used only in the reason text).

    Returns (position, reason): one sentence naming the position. An
    `empty` mark is included for a detection that could not read the
    machine, so the caller can say "unknown" instead of "no filter".
    """
    servers = [str(s) for s in (servers or []) if str(s).strip()]
    rules = list(nrpt or [])
    if not servers and not rules and not system_doh:
        return POS_NONE, ""
    kinds = {s: _ip_kind(s) for s in servers}
    real = [s for s in servers if kinds[s] != "invalid"]
    invalid = [s for s in servers if kinds[s] == "invalid"]
    # A PRODUCT NAME ALONE IS NOT A FILTER DETECTION. ControlD's free,
    # unfiltered anycast ranges (76.76.2.0/24, 76.76.10.0/24) are also
    # shipped by HookIP as a trusted DoH resolver and are deliberately NOT
    # in _FILTERING_NETS. Naming them "ControlD" is useful, but calling a
    # device configured for one a filter (POS_DEVICE, WARN) was a false
    # position: the same address was simultaneously "trusted resolver"
    # and "the filter". Only an address in the filtering ranges counts.
    named = [s for s in real
             if filter_product_of(s) and is_filtering_range(s)]
    names = []
    for s in named:
        p = filter_product_of(s)
        if p and p not in names:
            names.append(p)
    if named:
        # the filter's range is CONFIGURED: a registry fact, not a guess
        return POS_DEVICE, (
            f"the device: Windows is configured with "
            f"{' / '.join(names)} ({', '.join(named[:2])})"
            + (" - your DNS server forwards to it" if len(named) < len(real)
               else " - these ARE your DNS servers"))
    # WINDOWS POLICY IS A POSITION EVEN WHEN THE DNS SERVER VALUE COULD
    # NOT BE READ. This check used to sit below `if not real`, so a
    # machine with no readable resolver but an NRPT rule / DoH policy
    # answered POS_UNKNOWN "could not be read ()" - a false position with
    # empty parentheses instead of naming the policy that is really there.
    if rules or system_doh:
        what = ([f"{len(rules)} Windows DNS policy rule(s) ({rules[0]})"]
                if rules else [])
        if system_doh:
            what.append(f"the Windows DoH policy ({system_doh})")
        return POS_POLICY, (
            "Windows itself: " + " and ".join(what)
            + (" cover names" if len(what) > 1 else " covers names")
            + " outside the per-connection proxy, so those lookups never "
            "reach HookIP - they stay blocked whatever HookIP does")
    if not real:
        return POS_UNKNOWN, ("!empty: the DNS server value could not be "
                             "read (" + ", ".join(invalid[:2] or
                                                  servers[:2]) + ")")
    if invalid:
        return POS_UNKNOWN, ("!empty: only the other DNS value could be read "
                             "- (" + ", ".join(invalid[:2]) + ") is not an "
                             "address")
    # nothing known and no policy: a resolver that is NOT a known filter
    # product was configured - a filter can only show up in its ANSWERS
    where = ", ".join(real[:3])
    is_public = all(kinds[s] == "public" for s in real)
    # a public resolver with no product name: NOT called a filter (its
    # answers may still be hijacked, which the PTR probe below decides)
    base = (f"your DNS server ({where}), which is not a known filter "
            "product" if not is_public else
            f"your DNS server ({where}) is a public resolver")
    if intercepted:
        extra = (f" - it answered with rewritten addresses this session"
                 f" ({', '.join(block_ips[:2])})" if block_ips else
                 " - this session's plaintext answers were rewritten")
        return POS_UPSTREAM, (
            base + extra + ", so the filter sits BEHIND it, on the router or "
            "the network - a secure DNS bypass still gets its answer past it")
    # THE PTR PROBE. Only a PUBLIC IPv4 resolver can prove this: a router's
    # PTR record is its owner's choice, and IPv6 reverse zones are
    # unreliable (one malformed suffix would be a false verdict). A bare
    # callable is asked (the caller then pays the lookups); a MAPPING is a
    # memo measured elsewhere (the dashboard's off-thread probe) and is
    # read, never called.
    # AN EMPTY MAPPING IS NOT A CALLABLE. "Measured, nothing to ask" and
    # "no memo yet" are different facts, and the old code confused them:
    # it kept a `memo` (a dict) and an `_ask` (anything else), so a
    # MAPPING was still treated as something to call - `_ask = probe`, and
    # `_ask(s)` on a dict raises, gets swallowed, and the PTR answer is
    # never read (the reader only ever consulted `memo`). The dashboard's
    # tick therefore fell through to its own inline probe on every tick of
    # a session. Read the memo by KEY and call only a bare callable.
    if isinstance(probe, Mapping):
        _ask = probe.get
    elif callable(probe):
        _ask = probe
    else:
        _ask = None
    for s in real:
        if kinds[s] != "public" or ":" in s:
            continue
        try:
            got = _ask(s) if _ask is not None else None
        except Exception:           # noqa: BLE001 - a probe, not logic
            got = None
        if not got or not isinstance(got, (tuple, list)) or len(got) != 2:
            continue
        kind, ips = got
        if kind in _POS_PROBE_KINDS and ips:
            return POS_ONPATH, (
                f"{s} does not resolve to its own name: it answered with "
                f"its {'block page' if kind == 'blockpage' else 'sinkhole'}"
                f" ({', '.join(str(x)[:40] for x in ips[:2])}) - the filter "
                "sits ON THE PATH, so a plaintext answer here is already "
                "filtered")
    return POS_UNKNOWN, (
        base + " - whether a filter sits behind it cannot be told yet (no "
        "rewritten answer this session); it is named the moment one is seen")


def machine_dns_servers():
    """This machine's configured DNS servers (read-only, never raises).

    The app, the badge and the position classifier all ask through here,
    so one machine answer cannot be read three different ways."""
    try:
        from .winproxy import dns_servers as _dns_servers
        return [str(s) for s in (_dns_servers() or []) if str(s).strip()]
    except Exception:      # noqa: BLE001 — detection is best-effort
        return []


def blockpage_addresses():
    """Block-page addresses this machine already proved (15 min window).

    Only the addresses ANNOUNCED TWICE are returned: the position text
    says "the filter sits behind it", and one sighting is not proof."""
    now = time.time()
    with _LEARNED_LOCK:
        return [ip for ip, (exp, count) in _LEARNED_BLOCK_IPS.items()
                if exp > now and count > 1]


def self_name_probe(server, timeout=None):
    """Ask ONE resolver about ITSELF, the way the filter would hijack it.

    PTR <reversed addr> goes to `server` as a plain TCP/53 query (the same
    path as _plain_query, so a middlebox answering on the wire is seen
    too). The answer is "self" when it is the address's own name and
    "blockpage"/"sinkhole" when the resolver handed back a filter's page
    instead - the OpenDNS hit-nxdomain behavior, which proves
    interception. Returns None for no answer (blocked port 53, timeout),
    so an unreachable resolver is never called a filter.
    """
    import socket
    from . import dnsmsg as _dm
    name = _reverse_name(server)
    if not name:
        return None
    budget = _POS_PROBE_TIMEOUT if timeout is None else float(timeout)
    q = _dm.encode_query(name, 12)          # type 12 = PTR
    sock = None
    try:
        sock = socket.create_connection((str(server).strip("[]"), 53),
                                        timeout=max(0.5, min(budget, 2.0)))
        sock.settimeout(max(0.5, budget))
        sock.sendall(struct.pack(">H", len(q)) + q)
        ln = _recv_exact(sock, 2)
        if ln is None:
            return None
        resp = _recv_exact(sock, int.from_bytes(ln, "big"))
        if resp is None:
            return None
        rcode, answers = _dm.parse_response(resp, qname=name)
    except (OSError, ValueError, struct.error):
        return None
    finally:
        try:
            if sock is not None:
                sock.close()
        except OSError:
            pass
    ptrs = [v for (_n, t, _ttl, v) in answers if t == 12]
    cnames = [v for (_n, t, _ttl, v) in answers if t == 5]
    if any(is_filter_blockpage_name(v) for v in cnames + ptrs):
        return ("blockpage", [v for v in cnames + ptrs
                              if is_filter_blockpage_name(v)])
    a_recs = [v for (_n, t, _ttl, v) in answers if t in (1, 28)]
    if a_recs and all(is_sinkhole(x) for x in a_recs):
        return ("sinkhole", a_recs)
    if rcode == 0 and ptrs:
        return ("self", [p.rstrip(".") for p in ptrs])
    return None


def _recv_exact(sock, n):
    """Read exactly `n` bytes: bytes, or None when the peer closed early.

    None (not b'') is the "did not answer" signal, so a zero-length frame
    is never mistaken for a reply."""
    buf = b""
    while len(buf) < n:
        try:
            part = sock.recv(n - len(buf))
        except OSError:
            return None
        if not part:
            return None
        buf += part
    return buf


def _plain_public_answer(host):
    """Addresses for `host` from the first public TCP/53 server, or [].

    A small, dependency-free second opinion used OUTSIDE the resolver (the
    pinned-name check in the app): it never caches, never retries, and
    never touches the host's state."""
    q = _plain_query(host, 3, 4.0)
    return q[1] if q[0] == "ok" else []


def _plain_query(host, qtype, budget=6.0):
    """One plaintext DNS answer from the public servers: (status, ips).

    status is 'ok' (a real A/AAAA record), 'blockpage' (a filtering
    resolver handed out its own block-page address), 'sinkhole' (0.0.0.0),
    'nxdomain' (two servers agree the name does not exist), or 'none'
    (nobody answered: port 53 blocked or the network is down).

    This is a SECOND OPINION, not a resolver: it never caches, never
    retries a name and never touches the host's state. It is what proves
    the per-resolver verdict in Diagnostics: a resolver that answers with
    a block page - or not at all - cannot be trusted."""
    from . import dnsmsg as _dm
    query = _dm.encode_query(host, qtype)
    deadline = time.time() + max(1.0, float(budget))
    nx: list = []
    # ON THE WIRE, AS OTHERS SEE IT: a transparent middlebox can answer a
    # plaintext query itself, and Windows' own resolver (NRPT / policy
    # servers) is answered from the context of the process' interface, so
    # both queries are asked at one address from a connection bound to it
    want = str(_target_src_ip()) if host else ""
    for ip in TCP_DNS_FALLBACKS:
        if time.time() >= deadline:
            break
        sock = None
        try:
            sock = _bound_tcp(ip, 53, want, 2.5)
            sock.sendall(struct.pack(">H", len(query)) + query)
            ln = b""
            while len(ln) < 2 and time.time() < deadline:
                part = sock.recv(2 - len(ln))
                if not part:
                    break
                ln += part
            if len(ln) < 2:
                continue
            need = int.from_bytes(ln, "big")
            resp = b""
            while len(resp) < need and time.time() < deadline:
                part = sock.recv(need - len(resp))
                if not part:
                    break
                resp += part
            if len(resp) < need:
                continue
            rcode, answers = _dm.parse_response(resp, qname=host)
            if rcode == 3:
                nx.append(ip)
                if len(nx) >= 2:
                    return ("nxdomain", [])
                continue
            if rcode != 0:
                continue
            ips = _dm.extract_ips(answers, _dm.TYPE_A)
            if not ips:
                continue
            page = [x for x in ips if is_filter_blockpage(x)]
            if page:
                return ("blockpage", page)
            if all(is_sinkhole(x) for x in ips):
                return ("sinkhole", ips)
            return ("ok", [x for x in ips if not is_sinkhole(x)])
        except (OSError, ValueError):
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return ("nxdomain" if len(nx) >= 2 else "none", [])


def _bound_tcp(ip, port, want, timeout):
    """A TCP connection to ip:port bound to the address we egress on.

    getaddrinfo() asks Windows' resolver, whose policy (NRPT, per-interface
    servers) is applied for the interface the socket is bound to - an
    unbound socket is answered from an arbitrary one. Binding the query to
    the real egress address is what makes "what Windows answers" a fact
    about this network instead of a guess."""
    last = None
    for want_ip in ([want] if want else []):
        for fam in (socket.AF_INET, socket.AF_INET6):
            s = None
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.bind((want_ip, 0))
                s.connect((ip, port))
                return s
            except OSError as exc:
                last = exc
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
    try:
        return socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        raise last or OSError("connect failed")


def _target_src_ip():
    """The local address a connection to a public host would come from.

    Windows answers getaddrinfo() per interface (NRPT policies apply to
    the interface the client is bound to), so this is the address the
    probe must bind to in order to ask about THIS network."""
    for target in (("1.1.1.1", 53), ("9.9.9.9", 53)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(target)      # selects the route, sends nothing
            return sock.getsockname()[0]
        except OSError:
            continue
        finally:
            sock.close()
    return ""


TRUSTED = "trusted"
UNTRUSTED = "untrusted"
UNCHECKED = "unchecked"

_DOH_LABEL = "DNS-over-HTTPS"
_PLAIN_OK_LABEL = "plaintext DNS"
_FILTER_LABEL = "filtering DNS"

# Why a resolver's answer cannot be used (one sentence each, user-facing).
_REASON_TEXT = {
    "blockpage": "answered a blocked name with its filter's block page",
    "sinkhole": "answered a blocked name with 0.0.0.0 (the network's sinkhole)",
    "nxdomain": "says a working name does not exist (NXDOMAIN over port 53)",
    "none": "gives no answer at all over that method",
    "nocert": "the certificate store here cannot verify its chain",
    "blocked": "this network blocks that method (firewall / timeout)",
    "rcode": "answers with an error code instead of records",
    "wrong": "disagrees with every other resolver about a well-known name",
    "refuted": "disagrees with the authenticated DNS-over-HTTPS answer",
    "skipped": "not tested",
    "budget": "the probe ran out of time before asking it",
}

# the private probe name: if the network answers it, the network resolves
# PRIVATE names - a school/company LAN, not a public resolver
_RANGE_PROBE = "hookip-range-probe.invalid"
# wrong-answer thresholds: an unauthenticated transport needs two
# disagreeing answers (one stale or shared cache cannot condemn it)
_WRONG_CONFIRM = {"system": 2, "plain": 2, "tcp": 2, "udp": 2, "doh": 3}

# REMOVED: _answer_is_wrong(). Nothing called it, and its rule was not the
# one the app decides by: it required the reference answer to tell a
# block page apart, while the live judge() below condemns a method as soon
# as its evidence is "blockpage"/"sinkhole" - no reference needed - and
# separates "disagrees with the reference" as its own "refuted" strike
# (_WRONG_CONFIRM above). A second, divergent copy of that rule is how a
# deadline gets fixed in one place and stays broken in the other.


def _doh_label_of(name) -> str:
    """The resolver label HookIP's per-host memory uses for a name."""
    return f"{_DOH_LABEL} ({name})"


_FIXED_INFO_TYPES = None


def _fixed_info_types():
    """(IP_ADDR_STRING, FIXED_INFO) ctypes layouts, defined once."""
    global _FIXED_INFO_TYPES
    if _FIXED_INFO_TYPES is None:
        import ctypes

        class IP_ADDR_STRING(ctypes.Structure):
            pass

        IP_ADDR_STRING._fields_ = [        # winnt.h layout
            ("Next", ctypes.POINTER(IP_ADDR_STRING)),
            ("IpAddress", ctypes.c_char * 16),
            ("IpMask", ctypes.c_char * 16),
            ("Context", ctypes.c_ulong),
        ]

        class FIXED_INFO(ctypes.Structure):
            _fields_ = [
                ("HostName", ctypes.c_char * 132),
                ("DomainName", ctypes.c_char * 132),
                ("CurrentDnsServer", ctypes.POINTER(IP_ADDR_STRING)),
                ("DnsServerList", IP_ADDR_STRING),
                ("NodeType", ctypes.c_uint),
                ("ScopeId", ctypes.c_char * 260),
                ("EnableRouting", ctypes.c_uint),
                ("EnableProxy", ctypes.c_uint),
                ("EnableDns", ctypes.c_uint),
            ]

        _FIXED_INFO_TYPES = (IP_ADDR_STRING, FIXED_INFO)
    return _FIXED_INFO_TYPES


def _fixed_info_dns_ips(buf):
    """Walk FIXED_INFO.DnsServerList in `buf` -> list of IP address strings.

    Reading the buffer as TEXT was the bug: buf.value stops at the first NUL,
    which is the 132-byte HostName, so the parser only ever saw the computer
    name and never a DNS address. BOTH _system_dns_servers() and
    Resolver._dns_server_is_local() read the struct through this walker."""
    import ctypes as _ct
    _IP_ADDR_STRING, _FIXED_INFO = _fixed_info_types()
    out = []
    seen = set()
    try:
        info = _ct.cast(buf, _ct.POINTER(_FIXED_INFO)).contents
    except Exception:      # noqa: BLE001 - malformed buffer: report nothing
        return out
    node = _ct.pointer(info.DnsServerList)
    while node and len(out) < 8:
        addr = node.contents.IpAddress.decode("mbcs", "replace").strip()
        if addr and addr not in seen:
            try:
                ipaddress.ip_address(addr)
            except ValueError:
                pass
            else:
                seen.add(addr)
                out.append(addr)
        node = node.contents.Next
    return out


_ADAPTER_DNS_TYPE = None
_ADAPTER_DNS_PLACEHOLDER = ipaddress.ip_network("fec0:0:0:ffff::/64")


def _adapter_dns_type():
    """(SOCKET_ADDRESS, IP_ADAPTER_DNS_SERVER_ADDRESS) layouts, defined once."""
    global _ADAPTER_DNS_TYPE
    if _ADAPTER_DNS_TYPE is None:
        import ctypes
        from ctypes import wintypes as wt

        class SOCKET_ADDRESS(ctypes.Structure):
            _fields_ = [("lpSockaddr", ctypes.c_void_p),
                        ("iSockaddrLength", ctypes.c_int)]

        class IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
            pass

        IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [
            ("Length", wt.ULONG),
            ("Reserved", wt.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)),
            ("Address", SOCKET_ADDRESS),
        ]
        _ADAPTER_DNS_TYPE = (SOCKET_ADDRESS,
                             IP_ADAPTER_DNS_SERVER_ADDRESS)
    return _ADAPTER_DNS_TYPE


def _dns_ip_from_sockaddr(ptr, length):
    """Turn a SOCKET_ADDRESS payload into an IP string, or None.

    Handles sockaddr_in (AF_INET) and sockaddr_in6 (AF_INET6). An
    IPv4-mapped IPv6 address (::ffff:a.b.c.d, which Windows stores beside
    IPv4 DNS on dual-stack adapters) is normalized to its IPv4 form, so
    the same server is never listed twice or mistaken for a public v6 one.
    """
    if not ptr or not length or int(length) < 2:
        return None
    try:
        import ctypes as _ct
        base = int(ptr)
        family = _ct.cast(base, _ct.POINTER(_ct.c_ushort)).contents.value
        if family == 2 and int(length) >= 8:        # AF_INET
            raw = _ct.string_at(base + 4, 4)
            return socket.inet_ntop(socket.AF_INET, raw)
        if family == 23 and int(length) >= 24:      # AF_INET6
            raw = _ct.string_at(base + 8, 16)
            ip = socket.inet_ntop(socket.AF_INET6, raw)
            addr = ipaddress.ip_address(ip)
            if isinstance(addr, ipaddress.IPv6Address) \
                    and addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
            return ip
    except Exception:      # noqa: BLE001 - malformed socket address
        return None
    return None


def _adapter_dns_ips():
    """DNS server IP strings from every UP adapter, IPv4 AND IPv6.

    FIXED_INFO.DnsServerList holds char[16] addresses only, so IPv6 DNS
    servers (Router Advertisement RDNSS, DHCPv6, IPv6-only networks) were
    invisible to _system_dns_servers() and _dns_server_is_local(). Read
    GetAdaptersAddresses instead (zero admin, read-only). The Windows
    placeholder site-local DNS trio fec0:0:0:ffff::1-3 is filtered out:
    it is attached to idle/loopback adapters and is not a real resolver.
    """
    out = []
    if os.name != "nt":
        return out
    try:
        import ctypes
        from ctypes import wintypes as wt
        from . import netif
        aa_t = netif._aa_type()
        _, dns_t = _adapter_dns_type()
        iphlp = ctypes.WinDLL("iphlpapi")
        iphlp.GetAdaptersAddresses.argtypes = [
            wt.ULONG, wt.ULONG, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.POINTER(wt.ULONG)]
        iphlp.GetAdaptersAddresses.restype = wt.ULONG
        flags = 1 | 2 | 4       # skip unicast/anycast/multicast; KEEP DNS
        size = wt.ULONG(32768)
        buf = ctypes.create_string_buffer(size.value)
        rc = int(iphlp.GetAdaptersAddresses(0, flags, None, buf,
                                            ctypes.byref(size)))
        if rc == 111 or (rc != 0 and int(size.value) > len(buf)):
            buf = ctypes.create_string_buffer(max(32768, int(size.value)))
            size = wt.ULONG(len(buf))
            rc = int(iphlp.GetAdaptersAddresses(0, flags, None, buf,
                                                ctypes.byref(size)))
        if rc != 0:
            return out
        seen = set()
        p = ctypes.cast(buf, ctypes.POINTER(aa_t))
        while p:
            a = p.contents
            if int(a.OperStatus) == 1:      # IfOperStatusUp
                q = (ctypes.cast(a.FirstDns, ctypes.POINTER(dns_t))
                     if a.FirstDns else None)
                while q and len(out) < 16:
                    d = q.contents
                    ip = _dns_ip_from_sockaddr(d.Address.lpSockaddr,
                                               d.Address.iSockaddrLength)
                    if ip and ip not in seen:
                        try:
                            addr = ipaddress.ip_address(ip)
                        except ValueError:
                            addr = None
                        skip = addr is None or addr.is_unspecified
                        if not skip and isinstance(addr, ipaddress.IPv6Address):
                            skip = addr in _ADAPTER_DNS_PLACEHOLDER
                        if not skip:
                            seen.add(ip)
                            out.append(ip)
                    q = d.Next
            p = a.Next
    except Exception:      # noqa: BLE001 - the probe reports, never raises
        return out
    return out


def _system_dns_servers():
    """[(ip, 'port 53')] — the OS resolver the device is configured with.

    GetNetworkParams() fills a FIXED_INFO. Reading it as TEXT was the bug:
    `buf.value` stops at the first NUL, which is the 132-byte HOSTNAME, so
    the parser only ever saw "DESKTOP-xxxx" and this function returned []
    on every machine - the "device resolver" row (and the product naming
    that comes with it, e.g. "the filter owns this device") could never
    appear in the DNS trust panel. Walk the DNS_SERVER list instead.

    FIXED_INFO only carries IPv4 strings; GetAdaptersAddresses supplies
    the IPv6 DNS servers configured on UP adapters (RDNSS/DHCPv6/IPv6-only
    networks), deduplicated against the IPv4 list.
    """
    ips = []
    try:
        import ctypes

        _IP_ADDR_STRING, _FIXED_INFO = _fixed_info_types()
        iphlp = ctypes.windll.iphlpapi
        size = ctypes.c_ulong(65536)
        buf = ctypes.create_string_buffer(size.value)
        if iphlp.GetNetworkParams(buf, ctypes.byref(size)) == 0:
            ips.extend(_fixed_info_dns_ips(buf))
    except Exception:      # noqa: BLE001 - the probe reports, never raises
        pass
    try:
        ips.extend(_adapter_dns_ips())
    except Exception:      # noqa: BLE001 - the probe reports, never raises
        pass
    out = []
    seen = set()
    for ip in ips:
        if ip and ip not in seen:
            seen.add(ip)
            out.append((ip, "port 53"))
    return out


def trust_of_network(log=None, chunk=2, upstream="", budget=6.0,
                      timeout=4.0) -> DnsMethodTrust:
    """Prove which DNS METHOD works here (see DnsMethodTrust).

    Returns a trust object with one row per method and endpoint. It is
    read-only: nothing is cached and no setting is touched. `budget` caps
    the whole probe (seconds); `timeout` one request."""
    import ssl as _ssl
    t = DnsMethodTrust(log)
    news, name = RESOLVERS, "example.com"
    deadline = time.time() + max(1.0, float(budget))
    # 1. the reference: authenticated DoH, one request per resolver
    for rname, host, ip in news:
        if time.time() >= deadline:
            t.doh_fail(rname, "budget")
            continue
        cands = [ip] + list(RESOLVER_ALTS.get(rname, []))
        done = False
        for cand in cands:
            t0 = time.time()
            conn = None
            try:
                try:
                    conn = _DoHConn(cand, host, timeout=timeout, chunk=chunk,
                                    validate_by_ip=True, upstream=upstream)
                except _ssl.SSLCertVerificationError:
                    conn = _DoHConn(cand, host, timeout=timeout, chunk=chunk,
                                    validate_by_ip=False, upstream=upstream)
                try:
                    query = dnsmsg.encode_query(name)
                    resp = conn.request(host, query)
                finally:
                    conn.close()
                dt = time.time() - t0
                rcode, answers = dnsmsg.parse_response(resp)
                ips = dnsmsg.extract_ips(answers, dnsmsg.TYPE_A)
                if rcode == 0 and ips:
                    page = [x for x in ips if is_filter_blockpage(x)]
                    if page:
                        # an authenticated resolver handing out a filter's
                        # block page is answering on the filter's behalf
                        t.doh_ok(rname, page, dt, truthful=False)
                    else:
                        t.doh_ok(rname, ips, dt)
                else:
                    t.doh_rcode(rname, rcode)
                done = True
            except Exception as exc:   # noqa: BLE001 - one probe, one row
                t.doh_fail(rname, exc)
            if done:
                break
    t.set_peers([r[0] for r in news])
    # 2. the OS resolver
    t_sys = time.time()
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET,
                                   socket.SOCK_STREAM)
        t.system_ok([i[4][0] for i in infos], time.time() - t_sys)
    except OSError:
        t.system_ok([], time.time() - t_sys)
    st, ips = _plain_query(name, dnsmsg.TYPE_A)
    t.plain_outcome(st, ips)
    t.judge()
    dev = _system_dns_servers()
    if dev:
        # the device's own row is judged like any plaintext server: the
        # same rewritten wire answers it, so it shares the verdict - and
        # when it is the filter's own resolver, name the product
        v, why = t._verdicts.get("plain", (UNCHECKED, ""))
        if not why:
            why = trust_device_product(dev[0][0])
        t.set_device(dev[0][0], "port 53", v, why)
    return t


def trust_device_product(ip) -> str:
    """The filter product a device resolver belongs to, as a sentence."""
    prod = filter_product_of(ip)        # ONE naming rule, see its docstring
    if prod:
        return f"it is {prod}'s own resolver - the filter owns this device"
    return ""


class DnsMethodTrust:
    """Which DNS METHOD may be trusted on this network — proven, not assumed.

    The user's report: "some DNS have methods that may stop or ignore."
    A filter does not only block destinations, it also disables the
    resolver that would tell the truth, and it does it in ways a simple
    reachability probe cannot see:

    - a DoH endpoint that answers HTTP 403 / an HTML page / a block page;
    - an authenticated server that counts queries and starts refusing;
    - a plaintext server that answers block pages or a sinkhole;
    - plaintext DNS being rewritten on the wire (every answer disagrees
      with the authenticated one, so 'the LAN resolver answered' means
      nothing).

    So every method is judged by its ANSWERS: a fresh resolve over DoH is
    the reference (DoH is authenticated, so it cannot be rewritten on the
    wire), then every plaintext server and the OS resolver are compared
    with it. A method whose answers contradict the reference is
    UNTRUSTED; a method that answers nothing usable is UNCHECKED (it may
    be a firewall, a dead network or a filter - all that matters is that
    nothing goes to it). Only 'trusted' is allowed to carry traffic.

    The verdicts are attached to the rows they judge in Diagnostics, and
    a proven one is ENFORCED by the resolver - never only reported."""

    def __init__(self, log=None):
        self._log = log
        self._evidence: dict = {}
        self._strikes: dict = {}
        self._answered: set = set()
        self._verdicts: dict = {}
        self._truth_ips: list = []
        # union of every honest DoH answer seen: resolvers may legitimately
        # rotate subsets of a CDN's addresses, so a plaintext answer must be
        # compared with all authenticated answers, not only the last one
        self._ref_ips: list = []
        self._truth_from = ""
        self._device_ip = ""
        self._device_method = ""
        self._device_state = UNCHECKED
        self._device_why = ""
        self._rtt: dict = {}
        # the addresses an answer carried (so Diagnostics can name the
        # block-page / sinkhole / disagreeing address, not just the verdict)
        self._answer_ips: dict = {}

    # ------------------------------------------------------------ evidence
    def _bad(self, method, reason, name=""):
        """Record evidence that `method`'s answer cannot be trusted."""
        skey = f"{method}:{name}" if name else method
        # A REPEATED STRIKE COUNTS: "two disagreeing answers prove the
        # wire wrong" needs the second one too, so the count is kept.
        self._strikes[skey] = self._strikes.get(skey, 0) + 1
        if reason and not self._evidence.get(skey):
            self._evidence[skey] = reason or "wrong"

    def note_failure(self, method, reason, name=""):
        """A method failed: blocked by the network, or refused."""
        self._bad(method, reason, name)

    def _doh_reason(self, exc) -> str:
        """Map a DoH failure to why its answer cannot be used."""
        text = str(exc or "")
        low = text.lower()
        if "cert" in low or "ssl" in low and "verify" in low:
            return "nocert"
        for code in ("403", "429", "451"):
            if code in text:
                return "blocked"
        if "502" in text or "503" in text or "504" in text:
            return "blocked"
        if "html" in low or "parse" in low or "not dns" in low:
            return "blocked"
        return "blocked"

    def _record(self, method, status, ips, reason, name="", rtt=None):
        """One observation: status is a _plain_query()-style outcome."""
        if rtt is not None:
            self._rtt[method] = rtt
        # only real, non-empty addresses: str(None) would print as an
        # "address" in the Diagnostics row ("answered a blocked name
        # with its filter's block page: None")
        got = ([str(ip) for ip in (ips or ())
                if ip is not None and str(ip)])
        if got:
            self._answer_ips[f"{method}:{name}" if name else method] = \
                got[:4]
        if reason:
            self._bad(method, reason, name)
            return
        if status == "ok":
            # an answer WITH real addresses is what judge() needs to accept
            # a method at all (reachable-but-empty must not read as proven,
            # including a list whose only entries are None/empty strings)
            if not got:
                self._bad(method, "none", name)
                return
            # COMPARE THE ANSWER WITH THE AUTHENTICATED REFERENCE. The
            # class docstring and judge() promise that a plaintext method
            # contradicting the DoH answer is recorded as a "refuted" strike;
            # this comparison was missing, so a rewritten plaintext wire was
            # accepted as TRUSTED whenever it returned any syntactically
            # valid address. DoH is the reference itself, so only the other
            # methods are compared. One contradicting answer is a strike,
            # not yet a verdict (judge applies _WRONG_CONFIRM).
            if (method != "doh" and self._ref_ips
                    and not (set(got) & set(self._ref_ips))):
                self._bad(method, "refuted", name)
                return
            self._answered.add(f"{method}:{name}" if name else method)
        elif status in ("blockpage", "sinkhole"):
            self._bad(method, status, name)
        else:
            self._bad(method, status, name)

    # ------------------------------------------------------------ judging
    def _set_truth(self, status, ips, name=""):
        """The reference answer: the best authenticated DoH reply."""
        if ips:
            self._truth_ips = list(ips)
            for ip in self._truth_ips:
                if ip not in self._ref_ips:
                    self._ref_ips.append(ip)
            self._truth_from = _doh_label_of(name) if name else _DOH_LABEL
        elif status == "blockpage":
            self._truth_from = "filtered"

    def set_truth(self, ips, name=""):
        """The reference addresses (a test or an external proof may set)."""
        self._set_truth("ok", list(ips or []), name)

    def doh_ok(self, name, ips, rtt=None, truthful=True):
        """A resolver answered DoH successfully."""
        if truthful:
            self._set_truth("ok", ips, name)
        self._record("doh", "ok", ips, "" if truthful else "blockpage",
                     name, rtt)

    def doh_fail(self, name, exc):
        """A resolver failed over DoH (blocked, refused, a web page...)."""
        self._bad("doh", self._doh_reason(exc), name)

    def doh_rcode(self, name, rcode):
        """DoH answered, but with an error code instead of addresses."""
        self._bad("doh", "rcode", name)

    def plain_ok(self, ips, method="plain", name="", rtt=None):
        """A plaintext server answered with real-looking addresses."""
        self._record(method, "ok", ips, "", name, rtt)

    def plain_outcome(self, status, ips, method="plain", name=""):
        self._record(method, status, ips, "", name)

    def system_ok(self, ips, rtt=None):
        if ips:
            self._record("system", "ok", ips, "", "", rtt)
        else:
            self._record("system", "none", [], "", "", rtt)

    def judge(self):
        """Decide every method against the reference answer."""
        out = {}
        for m in ("doh", "plain", "tcp", "udp", "system"):
            need = _WRONG_CONFIRM.get(m, 2)
            # a DoH verdict is per endpoint; the method is only untrusted
            # when EVERY endpoint was caught (otherwise its peers carry on)
            if m == "doh":
                names = self._peers or tuple(
                    k.split(":", 1)[1] for k in self._evidence
                    if k.startswith("doh:"))
                caught = [n for n in names
                          if self._evidence.get(f"doh:{n}") in
                          ("blockpage", "sinkhole", "refuted")]
                dead = [n for n in names
                        if self._evidence.get(f"doh:{n}")]
                # SOME ENDPOINT ANSWERING HONESTLY IS THE VERDICT.
                #
                # This used to be `elif dead: UNCHECKED`, so ONE blocked
                # endpoint among five turned the METHOD verdict into
                # "DNS-over-HTTPS did not answer (blocked or down)" - a
                # sentence the Diagnostics table then printed while FOUR
                # endpoints had just answered honestly (measured: 4 ok + 1
                # 403 -> method 'unchecked'/'blocked'). The per-endpoint
                # rows already carry which one failed; the METHOD is usable.
                #
                # UNTRUSTED still needs EVERY endpoint caught (unchanged):
                # one filter block page does not condemn the method, and
                # the existing gate "one blocked endpoint does not condemn
                # the method" still holds.
                # an endpoint that ANSWERED is in _answered; an endpoint
                # that was never asked has neither evidence nor an answer
                # and reads UNCHECKED, never "trusted" (a probe that never
                # ran must not look like a probe that passed)
                honest = [n for n in names
                          if f"doh:{n}" in self._answered]
                if names and len(caught) == len(names):
                    out[m] = (UNTRUSTED, self._evidence[
                        f"doh:{caught[0]}"])
                elif honest:
                    out[m] = (TRUSTED, "")
                elif dead:
                    out[m] = (UNCHECKED, self._evidence[f"doh:{dead[0]}"])
                else:
                    out[m] = (UNCHECKED, "skipped")
                continue
            got = [k for k in self._evidence if k == m]
            if not got:
                if m in self._answered:
                    out[m] = (TRUSTED, "")
                else:
                    out[m] = (UNCHECKED, "skipped")
                continue
            notes = [self._evidence[k] for k in got]
            why = [r for r in notes if r in ("blockpage", "sinkhole")]
            refuted = [k for k in got if self._strikes.get(k, 1) >= need
                       and self._evidence.get(k) == "refuted"]
            if why:
                out[m] = (UNTRUSTED, why[0])
            elif refuted:
                out[m] = (UNTRUSTED, "refuted")
            else:
                out[m] = (UNCHECKED, notes[0] if notes[0] in _REASON_TEXT
                          else "none")
        self._verdicts = out
        return out

    # ------------------------------------------------------- device view
    def set_device(self, ip, method, state, why=""):
        self._device_ip = ip or ""
        self._device_method = method or ""
        self._device_state = state
        self._device_why = why or ""

    # ---------------------------------------------------------- learning
    def trusted_labels(self) -> list:
        """Resolver labels whose transport is trustworthy (a whitelist): a
        blocked network must not leave a resolver skipped for a whole
        session just because it answered a block page once."""
        rows = self.rows()
        if not rows or not self._truth_ips:
            return []
        return [_doh_label_of(n) for (m, n, _v, _w) in rows
                if m == "doh" and _v == TRUSTED]

    def trust_for(self, name) -> str:
        return self._verdicts.get("doh", (UNCHECKED, ""))[0]

    # REMOVED: freeze() / unfreeze(). Nothing called them, and the switch
    # they set could only make the verdicts WRONG: freeze() stopped
    # _record() from taking any new observation (so a network that changed
    # mid-session kept its old verdicts) and made trusted_labels() return
    # [] (so every resolver lost its whitelist) while judge() carried on
    # serving the frozen verdicts - an object that can no longer learn
    # from what it sees, which is the opposite of what its own docstring
    # promised ("what was proven stays proven"). A zero-caller switch
    # that can only cause a silent denial of service is not a feature.

    # ------------------------------------------------------------ report
    def rows(self):
        """(method, name, verdict, why) rows, DoH grouped by endpoint."""
        out = []
        names = list(self._peers) or sorted(
            {k.split(":", 1)[1] for k in self._evidence
             if k.startswith("doh:")})
        for n in names:
            r = self._evidence.get(f"doh:{n}")
            if r in ("blockpage", "sinkhole", "refuted"):
                out.append(("doh", n, UNTRUSTED, r))
            elif r:
                out.append(("doh", n, UNCHECKED, r))
            elif f"doh:{n}" in self._answered:
                out.append(("doh", n, TRUSTED, ""))
            else:
                # never asked: no probe behind this row, so not "trusted"
                out.append(("doh", n, UNCHECKED, "skipped"))
        for m, label in (("system", "system DNS (Windows)"),
                         ("plain", "public plaintext DNS")):
            v, w = self._verdicts.get(m, (UNCHECKED, "skipped"))
            out.append((m, label, v, w))
        return out

    _peers: tuple = ()

    def set_peers(self, names):
        self._peers = tuple(names)

    def _name_verdict(self, method, name):
        if method != "doh":
            return self._verdicts.get(method, (UNCHECKED, ""))[0]
        r = self._evidence.get(f"doh:{name}")
        if r in ("blockpage", "sinkhole", "refuted"):
            return UNTRUSTED
        if r:
            return UNCHECKED
        return TRUSTED if f"doh:{name}" in self._answered else UNCHECKED

    def _name_why(self, method, name):
        if method != "doh":
            return self._verdicts.get(method, (UNCHECKED, "skipped"))[1]
        r = self._evidence.get(f"doh:{name}")
        if r is not None:
            return r if r in _REASON_TEXT else "none"
        return "" if f"doh:{name}" in self._answered else "skipped"

    def answer_addresses(self, method, name=None) -> str:
        """The addresses an answer carried, joined for a Diagnostics row.

        A block-page verdict is actionable only when the user can see WHICH
        address the filter handed out (146.112.x.x is Cisco Umbrella /
        OpenDNS; 0.0.0.0 is a sinkhole). Without the address the row said
        "the filter's block page" and left the user to guess which filter.

        `name` is a DoH endpoint label; None means the method-level key.
        """
        skey = f"{method}:{name}" if name else method
        return ", ".join(self._answer_ips.get(skey, [])[:2])


# LEARNED BLOCK-PAGE ADDRESSES: a network-level filter that INTERCEPTS the
# plaintext destinations (this machine: every public resolver:53 refused and
# 1.1.1.1:53 answered with 146.112.59.12 — the user's NextDNS-run log) has
# rewritten the answers of the SYSTEM resolver and of every public DoH
# endpoint as well, so the known Cisco/OpenDNS ranges above are not enough:
# the block page simply claims its address is the site's. These are the
# filter's OWN web servers (a block page, a redirect host), never a real
# destination, so a name that resolves to one is proven filtered instead of
# being counted as resolved, poisoned or dead.
_LEARNED_BLOCK_IPS = {}          # ip -> (expiry, times announced)
_LEARNED_LOCK = threading.Lock()
_LEARNED_TTL = 900.0             # the address list is per network/session


def note_blockpage_address(ip):
    """Remember that `ip` is the network's block page (bounded, 15 min)."""
    try:
        a = ipaddress.ip_address(str(ip).strip("[]"))
    except (TypeError, ValueError):
        return
    # (NOT a.is_private: it is "not global" in this Python and would also
    # refuse the documentation/TEST-NET ranges a test needs. Only the
    # forms that can never be a public destination are skipped here.)
    if (a.is_loopback or a.is_link_local or a.is_multicast
            or a.is_unspecified or a.is_reserved):
        return          # those already have their own, stricter checks
    now = time.time()
    with _LEARNED_LOCK:
        _prev = _LEARNED_BLOCK_IPS.get(str(a))
        _n = (_prev[1] + 1) if _prev and _prev[0] > now else 1
        _LEARNED_BLOCK_IPS[str(a)] = (now + _LEARNED_TTL, _n)
        if len(_LEARNED_BLOCK_IPS) > 64:
            for k in [k for k, e in _LEARNED_BLOCK_IPS.items()
                      if e[0] <= now]:
                _LEARNED_BLOCK_IPS.pop(k, None)
            # Live entries (all inside the 15-minute TTL) are still
            # bounded: evict the earliest-expiring until the cap holds.
            while len(_LEARNED_BLOCK_IPS) > 64:
                _eldest = min(_LEARNED_BLOCK_IPS,
                              key=lambda k: _LEARNED_BLOCK_IPS[k][0])
                _LEARNED_BLOCK_IPS.pop(_eldest, None)


def learned_blockpage(ip, count_only=False):
    """True when `ip` is a block page this machine already proved.

    `count_only` reports whether it was announced TWICE or more, which the
    silent filters (Cloudflare Gateway / school proxies: one constant
    address, no brand hint) need before an address may be called theirs."""
    try:
        k = str(ipaddress.ip_address(str(ip).strip("[]")))
    except (TypeError, ValueError):
        return False
    now = time.time()
    with _LEARNED_LOCK:
        e = _LEARNED_BLOCK_IPS.get(k)
        if not e:
            return False
        if e[0] <= now:
            _LEARNED_BLOCK_IPS.pop(k, None)
            return False
    return e[1] > 1 if count_only else True

# one shared SSL context for ALL DoH connections: create_default_context
# reloads the Windows CA store on EVERY call (tens of ms); contexts are
# thread-safe for wrap_bio
_SSL_CTX = None
_SSL_CTX_LOCK = threading.Lock()

# LOCAL TRUST GAP: which roots did the shared context actually load?
# 'ok' = a normal Windows store (one or more roots); 'empty' = NO root
# could be loaded (a fresh or stripped Windows image, an OpenSSL that was
# not built with the Capath/CAPI store, a broken SSL_CERT_FILE); 'unknown'
# = not measured yet. Empty never means "trust nothing is fine": the
# pinned system roots below are still used, so DoH keeps working.
_TRUST_STATE = "unknown"

# PINNED ROOT AUTHORITY: the roots GitHub's update hosts chain to, so a
# machine whose Windows root store cannot be loaded can still CHECK FOR
# UPDATES and DOWNLOAD one. Certificate files live in assets\certs (the
# build bundles the whole folder) and are ADDED to the same context —
# a strict binary trust, the same standard as the Windows store, never a
# name match. A battery gate checks every file's fingerprint against
# this list and its validity dates, so a stale or swapped pin fails the
# build instead of silently ageing. Neither root expires before 2031.
GITHUB_ROOT_PINS = {
    # DigiCert Global Root G2 — api.github.com, github.com
    "digicert_global_root_g2.pem":
        "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
    # DigiCert Global Root CA (2006) — objects.githubusercontent.com, the
    # release-asset CDN the update download actually comes from
    "digicert_global_root_ca.pem":
        "4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161",
}


# REMOVED: _norm_fp(). It normalised a fingerprint into the lowercase form
# the pins use, and NOTHING needed it: _pem_fingerprint() already returns
# hashlib's lowercase hex, and the pins in GITHUB_ROOT_PINS are written in
# that same form, so the comparison is exact. A normaliser with no
# normalisation to do only invites a future caller to "fix" a mismatch
# that is really a stale pin.


def _pem_fingerprint(path):
    """SHA-256 of the DER inside a PEM file, lowercase hex (the form every
    published root fingerprint uses). '' when the file is not a
    certificate. Used by the pinned-root battery gate and by diagnostics;
    the TRUST DECISION itself is ssl's binary comparison, never this."""
    import base64
    import hashlib
    try:
        with open(path, "r", encoding="ascii", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return ""
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    if begin not in text or end not in text:
        return ""
    body = text.split(begin, 1)[1].split(end, 1)[0]
    try:
        der = base64.b64decode("".join(body.split()), validate=False)
    except (ValueError, TypeError):
        return ""
    return hashlib.sha256(der).hexdigest()


def _pem_not_after(path):
    """The certificate's notAfter as 'YYYY-MM-DD' ('' when unreadable)."""
    import tempfile
    try:
        with open(path, "rb") as fh:
            der_pem = fh.read()
        with tempfile.NamedTemporaryFile("wb", suffix=".pem",
                                         delete=False) as tmp:
            tmp.write(der_pem)
            tmp_name = tmp.name
        try:
            # the decode helper lives in the private _ssl module (the same
            # function ssl's own tests use); getattr keeps the type checker
            # out of a private stub, and a missing helper returns ''
            info = getattr(ssl, "_ssl")._test_decode_cert(tmp_name) \
                if hasattr(ssl, "_ssl") else {}
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raw = str(info.get("notAfter", ""))
        return datetime.datetime.strptime(
            raw, "%b %d %H:%M:%S %Y GMT").strftime("%Y-%m-%d")
    except (OSError, ValueError, AttributeError):
        return ""


def _make_default_context():
    """The shared DoH TLS context, with an explicit trust LADDER.

    1. The normal Windows store (certifi is deliberately not bundled, so
       nothing in the build can be a week out of date on its own).
    2. The PINNED GitHub roots above, added to the SAME context. A root
       that is already trusted changes nothing; on a machine whose store
       cannot be loaded these are what make the update check and the
       update download possible at all.
    3. A store that loaded NOTHING is recorded as a LOCAL trust gap
       (_TRUST_STATE == 'empty'), never as a block: the resolvers are
       then tried in SNI-visible 'host' mode first (still encrypted)
       instead of failing a handshake this machine cannot read.
    Verification is never disabled."""
    global _TRUST_STATE
    ctx = ssl.create_default_context()
    try:
        stats = ctx.cert_store_stats()
        if int(stats.get("x509", 0) or 0) <= 0:
            _TRUST_STATE = "empty"
        else:
            _TRUST_STATE = "ok"
    except (ValueError, TypeError, ssl.SSLError, AttributeError):
        _TRUST_STATE = "unknown"
    try:
        base = getattr(sys, "_MEIPASS", None) or os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))
        pin_dir = os.path.join(base, "certs")
        if os.path.isdir(pin_dir):
            for name in sorted(os.listdir(pin_dir)):
                if name.lower().endswith(".pem"):
                    try:
                        ctx.load_verify_locations(
                            cafile=os.path.join(pin_dir, name))
                    except (OSError, ssl.SSLError):
                        continue
    except OSError:
        pass
    return ctx


def _ssl_context():
    global _SSL_CTX
    with _SSL_CTX_LOCK:
        if _SSL_CTX is None:
            _SSL_CTX = _make_default_context()
    return _SSL_CTX


def trust_state():
    """Measure and return the loaded Windows root-store verdict.

    The Diagnostics row used to read the bare ``_TRUST_STATE`` before
    anything in the process had built the shared DoH TLS context, so a
    fresh report always said "Windows roots not measured yet" - even while
    the DoH rows in the SAME report were proving certificates worked.
    Asking through here builds the shared context once and records the
    real answer ('ok', 'empty' or 'unknown' when the probe itself fails)."""
    global _TRUST_STATE
    if _TRUST_STATE != "unknown":
        return _TRUST_STATE
    try:
        ctx = _ssl_context()
        stats = ctx.cert_store_stats()
        _TRUST_STATE = ("ok" if int(stats.get("x509", 0) or 0) > 0
                        else "empty")
    except (ValueError, TypeError, ssl.SSLError, AttributeError, OSError):
        _TRUST_STATE = "unknown"
    return _TRUST_STATE


_NOVERIFY_CTX = None


def _noverify_context():
    """An UNVERIFIED context, created only by the local-trust-gap path in
    _new_conn (no loadable root store AND the normal verified handshake
    already failed). It exists so that machine keeps ENCRYPTED DNS to the
    five built-in resolver addresses instead of dropping to plaintext;
    the caller has already logged exactly why. Never used anywhere else."""
    global _NOVERIFY_CTX
    with _SSL_CTX_LOCK:
        if _NOVERIFY_CTX is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            _NOVERIFY_CTX = ctx
    return _NOVERIFY_CTX


def is_sinkhole(ip):
    """Ad/tracker-blocking resolvers answer blocked names with a sinkhole
    address (0.0.0.0, ::) — treat those as 'no answer', not as a real
    destination. Canonicalizes first so every textual form of :: or 0.0.0.0
    is caught (e.g. 0:0:0:0:0:0:0:0)."""
    try:
        if ":" in ip:
            return socket.inet_pton(socket.AF_INET6, ip) == socket.inet_pton(socket.AF_INET6, "::")
        return socket.inet_pton(socket.AF_INET, ip) == socket.inet_pton(socket.AF_INET, "0.0.0.0")
    except (OSError, ValueError):
        pass
    return ip in SINKHOLE_ADDRESSES or ip.startswith("127.") or ip == "::1"


class ResolveError(Exception):
    pass


_PRIVATE_SUFFIXES = (".local", ".lan", ".home", ".internal", ".corp",
                     ".intranet", ".localdomain", ".private", ".test",
                     ".example", ".invalid", ".localhost")


def _is_private_ip(ip):
    """True for loopback/link-local/private/CGNAT/ULA/reserved addresses —
    ranges a PUBLIC hostname should never legitimately point at in a
    plaintext answer. Handles IPv4-mapped IPv6 forms."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    cgnat = (isinstance(a, ipaddress.IPv4Address)
             and a in ipaddress.ip_network("100.64.0.0/10"))
    return (not a.is_global) or cgnat


def _dns_truncated(resp):
    """TC bit of a REAL DNS header, False for short/garbage payloads.

    A truncated answer section still parses (whatever records fit), so
    accepting one means using a PARTIAL address list - and over plaintext
    UDP a spoofed TC is a cheap way to push the resolver onto a weaker
    channel. The QR gate keeps this from misreading a non-DNS fragment
    (test doubles, a cut datagram) as "truncated"."""
    if not resp or len(resp) < 12 or not (resp[2] & 0x80):
        return False
    return bool(resp[2] & 0x02)


def _is_impossible_ip(ip):
    """True for an address a PUBLIC hostname can never legitimately use:
    unspecified (0.0.0.0 / ::), multicast, broadcast or reserved.

    These are the classic POISON values ("0.0.0.0 = blocked", a multicast
    address nobody can connect to, the broadcast address) and a DNS
    answer containing one is evidence of tampering, not a destination.

    Deliberately NOT here: loopback, RFC1918, ULA and CGNAT. A hosts-file
    override or a corporate split-DNS answer legitimately uses those.
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.is_unspecified or a.is_multicast or a.is_reserved:
        return True
    if isinstance(a, ipaddress.IPv4Address) \
            and a == ipaddress.IPv4Address("255.255.255.255"):
        return True
    return False


def _answers_match_qtype(ips, qtype):
    """True when every address belongs to the record type that was asked.

    The CROSS-TYPE fallback deliberately caches the OTHER family's answer
    under the requested key ("positive cached, negative cleared"): an
    AAAA NODATA on an A-only host leaves the IPv4 answer in
    ``_cache[(host, TYPE_AAAA)]``. Such an entry is NOT evidence that
    this record type resolved before, so the tamper-evidence check must
    not treat it as a contradiction - it fired a false "this network may
    be tampering with secure DNS" WARN and a bogus 30-s stale serve on
    EVERY AAAA lookup of EVERY A-only host (alertus.lexnyc.org, the
    roblox edges in the wild log).

    A real DoH answer is family-pure: dnsmsg.extract_ips() keeps only
    records of the requested type, so an A answer is always IPv4 and an
    AAAA answer always IPv6. Unknown record types / unreadable values
    answer True (be conservative, keep the old behavior).
    """
    try:
        vals = [str(ip) for ip in (ips or ())]
    except TypeError:
        return True
    if not vals:
        return True
    if qtype == dnsmsg.TYPE_AAAA:
        return all(":" in ip for ip in vals)
    if qtype == dnsmsg.TYPE_A:
        return all(":" not in ip for ip in vals)
    return True


def _public_hostname(host, excluded=()):
    """False for names that plausibly live on a LAN and may legitimately
    resolve to private addresses: single-label, private-ish suffixes,
    reserved names, or user-excluded domains."""
    h = host.strip("[]").lower().rstrip(".")
    if not h or "." not in h or h == "localhost":
        return False
    if h.endswith(_PRIVATE_SUFFIXES):
        return False
    try:
        from .proxy import is_excluded
        if is_excluded(h, excluded or ()):
            return False
    except Exception:
        pass
    return True


def _open_doh_socket(ip, timeout=3.5, upstream=""):
    """Open a TCP socket to the DoH resolver, optionally through the
    configured HTTP upstream.

    Cisco Umbrella and corporate Wi-Fi often allow HTTPS only through the
    network's proxy while blocking direct 1.1.1.1/8.8.8.8. DoH used to
    ignore the detected upstream entirely, fell back to Umbrella system
    DNS, and every blocked site looked like a HookIP failure. CONNECT
    through the same upstream HookIP uses for normal traffic is the strong
    fallback. Never logs credentials."""
    up = str(upstream or "").strip()
    if not up:
        return socket.create_connection((ip, 443), timeout=timeout)
    from .proxy import _upstream_auth_header, _upstream_target
    phost, pport = _upstream_target(up)
    if not phost:
        return socket.create_connection((ip, 443), timeout=timeout)
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
        try:
            sock.settimeout(timeout)
            auth = _upstream_auth_header(up)
            _ip_txt = str(ip)
            _auth_host = (f"[{_ip_txt}]"
                          if ":" in _ip_txt and not _ip_txt.startswith("[")
                          else _ip_txt)
            req = (f"CONNECT {_auth_host}:443 HTTP/1.1\r\n"
                   f"Host: {_auth_host}:443\r\n"
                   "Proxy-Connection: keep-alive\r\n").encode() + auth + b"\r\n"
            sock.sendall(req)
            head = b""
            while b"\r\n\r\n" not in head:
                part = sock.recv(4096)
                if not part:
                    raise OSError("upstream proxy closed during CONNECT")
                head += part
                if len(head) > 16384:
                    raise OSError("upstream proxy CONNECT response too large")
            hdr, _sep, tail = head.partition(b"\r\n\r\n")
            status = hdr.split(b"\r\n", 1)[0]
            # HTTP/1.1 allows a status line with NO reason phrase
            # ("HTTP/1.1 200\r\n"), and a proxy may also send HTTP/1.0.
            # The old `b" 200 " in status` test rejected "HTTP/1.1 200"
            # and fell back to a DIRECT connect that a restricted network
            # blocks. Parse the status tokens, like proxy._via_upstream.
            parts = status.split()
            if (len(parts) < 2 or not parts[0].startswith(b"HTTP/")
                    or parts[1] != b"200"):
                raise OSError(
                    "upstream proxy refused CONNECT to the DoH resolver "
                    f"({status.decode(errors='replace')[:80]})")
            if tail:
                # CONNECT is answered before the client sends TLS; any
                # bytes after the header block are not readable via the
                # plain socket API used here and would corrupt the TLS
                # handshake if silently discarded.
                raise OSError(
                    "upstream proxy sent unexpected data after CONNECT 200")
            return sock
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            raise
    except OSError:
        # STRONG DNS FALLBACK: an upstream that cannot tunnel DoH must
        # not disable secure DNS when direct resolver IPs are reachable.
        return socket.create_connection((ip, 443), timeout=timeout)


class VerifiedNegative(ResolveError):
    """NXDOMAIN confirmed over a trusted channel (DoH / DNS-over-TCP).
    Falling back to plaintext/system DNS would risk serving poisoned data."""
    pass


class FilteredAnswer(ResolveError):
    """The answer came over a method the machine PROVED is rewritten here.

    Used instead of an address (never instead of an exception), so a
    caller that treats ResolveError as 'no answer' keeps working."""
    pass


def no_addresses_reason(known=None):
    """The REASON text after 'no addresses for <host> (...' .

    "dead domain" is a verdict; an unreachable network is not. A bug-report
    log for a machine that had just slept showed 80 WARNs reading "no
    addresses (DNS unreachable or dead domain)" for hosts that resolve
    fine on that machine every day - the text invited exactly the wrong
    diagnosis. A KNOWN network outage says so."""
    if known:
        return ("the network is unreachable right now (network problem, "
                "not a dead domain)")
    return "DNS unreachable or dead domain"


class _DoHConn:
    """A DoH HTTPS connection with a fragmented ClientHello.
    Supports HTTP/1.1 keep-alive so one connection can serve many queries."""

    # declared as Any so the response pipeline can be exercised by tests
    # with duck-typed stand-ins (a real TLS session needs a live server)
    ssl: Any
    sock: Any
    _bio_in: Any
    _bio_out: Any

    def __init__(self, ip, host, timeout=3.5, chunk=2, keepalive=False,
                 validate_by_ip=True, upstream="", verify=True):
        self.ip = ip
        self.host = host
        # kept for the handshake deadline (the raw socket's own timeout may
        # be re-set per request; the stall bound must not move with it)
        self._timeout = timeout
        self.validate_by_ip = validate_by_ip   # True = SNI-LESS (IP-SAN)
        self.upstream = str(upstream or "")
        self.sock: Any = _open_doh_socket(ip, timeout, upstream)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(timeout)
        # verify=False is used ONLY on a machine with no loadable root
        # store, and only after the normal verified handshake failed (see
        # _new_conn): the socket still goes to one of the built-in
        # resolver ADDRESSES, so it is the same trust level that resolver
        # already had before encrypted DNS.
        ctx = _noverify_context() if verify is False else _ssl_context()
        self._bio_in = ssl.MemoryBIO()
        self._bio_out = ssl.MemoryBIO()
        # SNI-LESS by default: server_hostname=IP validates the cert's
        # iPAddress SAN and Python omits the SNI extension entirely for IP
        # literals. With the old server_hostname=<resolver name> every
        # ClientHello carried 'cloudflare-dns.com' etc. in PLAINTEXT SNI —
        # a DPI filter could block each DoH endpoint BY NAME and silently
        # push HookIP down the plaintext fallbacks. Certificates without
        # an IP SAN fail here; _new_conn retries with the hostname.
        sni = ip if validate_by_ip else host
        # everything after create_connection is wrapped: a wrap_bio/handshake
        # failure used to leave the raw socket open (leaked FDs, one per bad
        # cert until the pool burned out)
        try:
            self.ssl = ctx.wrap_bio(self._bio_in, self._bio_out,
                                    server_hostname=sni)
            self._handshake(chunk)
        except BaseException:
            try:
                self.sock.close()
            except OSError:
                pass
            raise
        self.keepalive = keepalive
        self.alive = True
        self.used = time.time()
        self._reqlock = threading.Lock()   # one query at a time on this conn

    def _frag_send(self, data, chunk):
        """chunk >= 1 fragments (1-byte segments at chunk=1); chunk < 1
        (0 — what _handshake passes for non-first flights) sends whole."""
        if chunk < 1:
            self.sock.sendall(data)
            return
        # HONOR the configured fragment size EXACTLY. The old cap
        # raised the effective size to len/64 on a multi-KB
        # ClientHello, so fragment_size=1 (the 'stealthiest'
        # setting) actually sent 8-30-byte pieces - the SNI was
        # no longer split every byte and a passive DPI could
        # match the hostname in ONE segment. The cap traded the
        # user's selected protection for syscall count; an
        # explicit 1-byte setting now really means 1 byte.
        eff = max(1, int(chunk))
        i = 0
        while i < len(data):
            size = min(eff, len(data) - i)
            self.sock.sendall(data[i:i + size])
            i += size

    def _handshake(self, chunk):
        first = True
        # TOTAL deadline: each recv is bounded by the socket timeout, but
        # the LOOP was not — a network dribbling 1 byte every 4 s kept
        # every handshake alive forever (each recv succeeded, reset the
        # timeout, and the loop simply went around again). The caller's
        # connection thread then hung for the process lifetime. Bounded
        # now: 2× the connect timeout and the handshake fails cleanly.
        deadline = time.time() + 2 * self._timeout
        while True:
            if time.time() > deadline:
                raise ResolveError("DoH handshake stalled (no progress)")
            try:
                self.ssl.do_handshake()
                return
            except ssl.SSLWantReadError:
                out = self._bio_out.read()
                if out:
                    self._frag_send(out, chunk if first else 0)
                    first = False
                d = self.sock.recv(16384)
                if not d:
                    raise ResolveError("connection closed during DoH handshake")
                self._bio_in.write(d)
            except ssl.SSLWantWriteError:
                out = self._bio_out.read()
                if out:
                    self._frag_send(out, chunk if first else 0)
                    first = False

    def _flush_out(self):
        while True:
            out = self._bio_out.read()
            if not out:
                break
            self.sock.sendall(out)

    def request(self, host, payload, timeout=5.0):
        # NOTE: the caller (Resolver pool checkout) holds self._reqlock for
        # the duration of this call — locking here again would deadlock.
        if not self.alive:
            raise ResolveError("session closed")
        self.sock.settimeout(timeout)
        conn_hdr = "keep-alive" if self.keepalive else "close"
        head = (
            "POST /dns-query HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Content-Type: application/dns-message\r\n"
            "Accept: application/dns-message\r\n"
            "Accept-Encoding: identity\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: {conn_hdr}\r\n\r\n"
        ).encode("ascii")
        self.ssl.write(head + payload)
        self._flush_out()
        # TOTAL deadline (same slow-drip stall as the handshake): every
        # recv is bounded by the socket timeout but a network sending 1
        # byte every 4 s never lets one fire — both hedge workers could
        # hang forever and resolve() with them. Bounded at timeout + 5 s.
        deadline = time.time() + max(timeout, 5.0) + 5.0
        status_code = None
        buf = b""
        body = None
        clen = None
        chunked = False
        while True:
            if time.time() > deadline:
                self.alive = False
                raise ResolveError("DoH response stalled (no progress)")
            if chunked and body is not None:
                body = _dechunk(body)
                if body is not None:
                    if len(body) > _MAX_DNS_BODY:
                        self.alive = False
                        raise ResolveError(
                            f"DoH response too large ({len(body)} bytes, "
                            f"max {_MAX_DNS_BODY}) — refused")
                    self.used = time.time()
                    return self._validated(body, payload)
            elif clen is not None and body is not None and len(body) >= clen:
                self.used = time.time()
                return self._validated(body[:clen], payload)
            try:
                chunk = self.ssl.read(65536)
            except ssl.SSLWantReadError:
                try:
                    data = self.sock.recv(65536)
                except (socket.timeout, OSError):
                    self.alive = False
                    break
                if not data:
                    self.alive = False
                    break
                self._bio_in.write(data)
                continue
            except ssl.SSLWantWriteError:
                self._flush_out()
                continue
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                self.alive = False
                break
            if not chunk:
                self.alive = False
                break
            buf += chunk
            if clen is None:
                sep = buf.find(b"\r\n\r\n")
                if sep < 0:
                    if len(buf) > 65536:
                        self.alive = False
                        break
                    continue
                headers = buf[:sep].decode("latin1", "replace")
                # HTTP status was never checked: a filtering middlebox
                # answering 403/502 (or the resolver erroring) produced a
                # generic 'response is not a DNS message' retry loop with
                # no honest reason in the logs. DoH answers with 200 —
                # anything else is named and refused.
                m_status = re.match(r"HTTP/1\.[01] (\d{3})", headers)
                status_code = int(m_status.group(1)) if m_status else 0
                for line in headers.split("\r\n")[1:]:
                    low = line.lower()
                    if low.startswith("content-length:"):
                        try:
                            clen = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            clen = None
                    elif low.startswith("transfer-encoding:") and "chunked" in low:
                        chunked = True
                if status_code != 200:
                    self.alive = False
                    raise ResolveError(f"DoH HTTP {status_code or 'garbage'} "
                                       f"from {self.ip} (not a DNS answer)")
                if clen is not None and clen > _MAX_DNS_BODY:
                    self.alive = False
                    raise ResolveError(
                        f"DoH response too large ({clen} bytes declared, "
                        f"max {_MAX_DNS_BODY}) — refused")
                body = buf[sep + 4:]
            else:
                # accumulate the body — overwriting with `buf` would paste
                # the HTTP HEADERS back into the DNS message (this caused
                # 'truncated name' parse failures on multi-record
                # responses, e.g. Google DoH). body is always bytes here
                # (this branch only runs after the header block set it);
                # `or b""` keeps that provable for type checkers.
                body = (body or b"") + chunk
            # Chunked framing adds its own size lines: only bound the RAW
            # accumulation loosely (decoded body is checked after _dechunk),
            # otherwise a legal 65535-byte DNS answer would be refused for
            # its chunk headers.
            if body is not None and not chunked and len(body) > _MAX_DNS_BODY:
                self.alive = False
                raise ResolveError(
                    f"DoH response too large ({len(body)} bytes, "
                    f"max {_MAX_DNS_BODY}) — refused")
            if chunked and body is not None and \
                    len(body) > _MAX_DNS_BODY * 2 + 4096:
                self.alive = False
                raise ResolveError(
                    f"DoH chunked response too large ({len(body)} bytes) — "
                    "refused")
        # connection ended — anything short of the promised length is
        # incomplete; raising triggers a fresh-session retry upstream
        if body and clen is not None and len(body) < clen:
            raise ResolveError("incomplete DoH response (connection cut)")
        if not body:
            return b""
        return self._validated(body, payload)

    def _validated(self, body, payload):
        """Guard against transport garbage (HTTP headers, split bodies): a DNS
        response must echo the query's transaction ID."""
        if len(body) >= 12 and body[:2] == payload[:2]:
            # TXID alone is only 16 bits. A resolver/middlebox could swap
            # in another domain answer while keeping the ID (cache
            # poisoning); require the echoed question/flags to match too.
            if dnsmsg.response_matches_query(body, payload):
                if _dns_truncated(body):
                    # TC means the answer was CUT: using it means using a
                    # partial address list (or letting a middlebox push us
                    # onto UDP). A fresh session/next resolver retries.
                    raise ResolveError(
                        "truncated DoH response (TC set) - retrying")
                return body
            raise ResolveError(
                "DoH response question/flags do not match the query")
        raise ResolveError("response is not a DNS message")

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass

    def healthy(self, max_idle=25.0):
        """Reusable if alive and idle under ~30s (server-side keep-alive timeout)."""
        return self.alive and (time.time() - self.used) < max_idle


def _dechunk(data):
    """Decode a chunked body; return the full payload once the final chunk
    (0-length) has arrived, else None (need more data)."""
    out = bytearray()
    i = 0
    while True:
        nl = data.find(b"\r\n", i)
        if nl < 0:
            return None
        try:
            size = int(data[i:nl].split(b";")[0], 16)
        except ValueError:
            # a malformed chunk header returning the PARTIAL body
            # would pass the transaction-id check (the id sits in
            # the first chunk) and be parsed as a truncated DNS
            # message — refuse instead; the caller retries on a
            # fresh session
            raise ResolveError("malformed chunked DoH response")
        if size == 0:
            return bytes(out)
        if len(data) < nl + 2 + size + 2:
            return None
        out += data[nl + 2: nl + 2 + size]
        i = nl + 2 + size + 2


class Resolver:
    """Cached, fault-tolerant resolver shared by the proxy threads."""

    def __init__(self, cfg, log, chunk=2):
        self.cfg = cfg
        self.log = log
        self.chunk = chunk
        self._cache = {}                      # name -> (expiry, ips)
        self._neg_cache = {}                  # name -> (expiry, reason)
        # ALTERNATE ADDRESSES: the hedged DoH race asks SEVERAL resolvers
        # the same question, but only the first positive answer wins —
        # every other resolver's answer was discarded. Geo-DNS services
        # (Roblox's is the wild case) answer DIFFERENT regional edges per
        # resolver region, so the discarded answers are real, usable
        # addresses of the same service — exactly what a host whose one
        # and only resolved edge is dead needs. Recorded per host with a
        # short ttl; the proxy races them (same SNI, client TLS still
        # validates) when the primary address's TCP connect dies.
        self._alt_addrs = {}                  # host -> (expiry, [ips])
        self._lock = threading.Lock()
        self._start_idx = 0
        self._lat = {}                          # resolver name -> EMA latency (s)
        self._cb_fail = {}                      # resolver -> consecutive failures
        # GLOBAL DoH-outage backoff: when ALL resolvers fail at the
        # transport level three times in a row, every new domain used to
        # burn the full 8 s hedge budget again before plaintext started.
        # The cooldown makes those lookups fail over in milliseconds;
        # the next probe after it re-checks recovery automatically.
        self._doh_outage_until = 0.0
        self._doh_outage_strikes = 0
        # SYSTEM-DNS SINGLE-FLIGHT: getaddrinfo has no timeout, so a
        # blackholed Windows resolver parks the worker for MINUTES. Each
        # lookup used to spawn ANOTHER blocked getaddrinfo thread, so a
        # DNS outage leaked one OS lookup per host/retry. One in-flight
        # system lookup serves the whole outage; a 5 s cooldown after the
        # first timeout suppresses the next burst (the blocked thread is
        # re-used until it returns).
        self._sys_dns_lock = threading.Lock()
        self._sys_dns_thread = None
        self._sys_dns_until = 0.0
        self._cb_open = {}                      # resolver -> cooldown-until (ts)
        self._inflight = {}                     # host -> Event (lookup coalescing)
        self._inflight_lock = threading.Lock()
        # (host, qtype) -> expiry: the last lookup found NO usable answer
        # (no resolver ANSWERED at all). Absorbs a retry burst without
        # re-running the chain, expires in 3 s (see _memo_hit).
        self._miss_seen = {}
        self.verbose_stats = {}               # resolver -> success count
        self._pool = {}                       # resolver name -> [_DoHConn, ...]
        self._sni_mode = {}                   # resolver -> 'ip' | 'host'
        self._sni_mode_ts = {}                # resolver -> last fallback ts
        self._doh_upstream_logged = set()      # resolver names logged once
        self._last_plain_warn = 0.0           # throttles the DoH-fallback warn
        self._cert_warned = {}                # resolver -> cert-fail warned
        self._ctx_soft = {}                   # resolver -> ts, host worked
        self._pin_warned = False              # pinned-root repair note
        # PER-DOMAIN SECURE-DNS BYPASS ("force-ignore"): hosts where secure
        # DNS had no answer while plaintext DNS did — every lookup of such
        # a domain used to re-burn the full DoH attempt (and, for
        # split-horizon names, end in a verified NXDOMAIN) forever.
        self._doh_bypass = {}                 # host -> (expiry, reason)
        self._BYPASS_TTL = 900                # 15 min per domain
        self._BYPASS_CAP = 256
        # how long past its expiry a cached DoH answer may be served as
        # stale when every resolver path fails (RFC 8767-style)
        self._STALE_MAX = 600
        # host -> ts of the FIRST stale serve: the per-serve ttl-30 re-cache
        # would otherwise extend the staleness window on every lookup, so
        # total staleness is measured from the first serve and hard-capped
        self._stale_since = {}
        # host -> ts of the last 'sudden NXDOMAIN' tamper-evidence WARN
        # (a domain that resolved minutes ago but is now NXDOMAIN from
        # every channel a network can tamper with — warn ONCE per host,
        # repeats stay debug)
        self._nx_flip_warned = {}
        # Live-dashboard Secure-DNS health: degraded=True from the first
        # plaintext fallback warn until DoH answers again (the recovery is
        # then logged ONCE — degradation was always warned, recovery used
        # to be silent). The counters feed the dashboard badge.
        self._doh_degraded = False
        self._plain_fallback_count = 0
        self._tamper_events = 0
        self._blockpage_drops = 0
        # a plaintext answer WAS a filter's block page this session: port 53
        # is rewritten here, so "the LAN resolver answered" is not trust
        self._network_intercepted = False
        # WHERE A DETECTED FILTER SITS (doh.filter_position): the self-name
        # probe's memo and its in-flight flag. The probe is a network call,
        # so the dashboard reads the memo and a background worker fills it.
        # BUT AN EMPTY MAPPING IS THE END OF IT. _pos_probe_async refuses
        # to start while "a memo exists", and an empty dict is a memo, so
        # a network with no PUBLIC resolver was never measured again: the
        # badge kept saying "cannot be told yet" for the whole session,
        # even after the user moved from a LAN router to a public resolver.
        # A memo is valid only for the server set it was measured on, so
        # remember that set and ask again when it changes.
        self._pos_probe = None        # dict(server -> (kind, ips) | None)
        self._pos_probe_busy = False
        self._pos_probe_for: frozenset = frozenset()
        # host -> (ts, [ips]) for the SYSTEM resolver's answers on public
        # names, compared against a fresh secure answer (see _via_system)
        self._pinned_ips = {}
        # WHICH DNS METHOD MAY BE TRUSTED ON THIS NETWORK: the diagnostics
        # prove it (DnsMethodTrust); until then nothing is refused, and a
        # proven verdict outranks a remembered bypass for the session
        self._trust_verdicts = {}
        self._plain_wrong = 0
        self._trust_watch_busy = False
        self._trust_watch_at = 0.0
        # SPOOFED/UNUSABLE ANSWERS dropped (0.0.0.0, multicast, reserved):
        # counted and surfaced, because silently dropping them made a
        # poisoned network look like an ordinary "site is down".
        self._spoof_drops = 0
        self._spoof_warned = {}               # host -> last WARN ts
        self._last_source = None
        # network-down window: set when a resolver fails with
        # WinError 10051/10065 (Wi-Fi/VPN down). While it is set the
        # breaker does NOT demote resolvers - an outage is not a
        # resolver problem (the reporting log demoted five resolvers
        # during one unplug).
        self._net_down_until = 0.0
        # per-query CONSENSUS EVIDENCE (last lookup): which public
        # servers refused the name and which plaintext server answered.
        # Used to decide whether a negative answer may be cached at all.
        self._last_nx_servers = []
        self._last_udp_source = None
        self._pool_lock = threading.Lock()
        self._pool_max = profile().doh_pool_per_resolver  # hardware-scaled
        self._pending = {}                    # resolver -> conns being created
                                              # (slot reserved pre-creation;
                                              # guarded by _pool_lock)

    def _doh_upstream(self):
        """The configured HTTP upstream for direct DoH connections —
        empty when none, or when it points back at HookIP itself (avoid an
        infinite loop). On Cisco Umbrella/corporate Wi-Fi this is the only
        path to an encrypted resolver."""
        try:
            up = str(getattr(self.cfg, "upstream_proxy", "") or "").strip()
            if not up:
                return ""
            from .proxy import _upstream_target
            h, p = _upstream_target(up)
            own = int(getattr(self.cfg, "port", 0) or 0)
            if h in ("127.0.0.1", "localhost", "::1") and own and p == own:
                return ""
            return up
        except Exception:       # noqa: BLE001 — direct DoH still works
            return ""

    def _new_conn(self, name, ip, dns_host):
        """Create one pooled DoH connection, SNI-less when the resolver's
        certificate carries an IP SAN (all bundled resolvers do, verified
        live). A cert without an IP SAN falls back to the hostname (SNI
        visible) and the working mode is cached per resolver."""
        return self._open_conn(name, ip, dns_host)

    def _open_conn(self, name, ip, dns_host, verify=True):
        """_new_conn's body with the TLS-verification switch explicit: the
        unverified retry (see the last except) goes through here, so a
        pooled unverified connection is only ever created by that path."""
        mode = self._sni_mode.get(name, "ip")
        # LOCAL TRUST GAP (see _TRUST_STATE): when the shared context
        # could not load a single root, an SNI-less chain this machine
        # cannot verify is retried ONE more time as an ordinary hostname
        # handshake — an expired company root or a re-issued chain often
        # covers the name and not the IP SAN. A resolver whose host form
        # worked is remembered for 15 min and goes straight there.
        if mode == "ip" and _TRUST_STATE == "empty":
            soft = getattr(self, "_ctx_soft", {}).get(name, 0)
            if time.time() - soft < 900:
                mode = "host"
        upstream = self._doh_upstream()
        if upstream and name not in self._doh_upstream_logged:
            self._doh_upstream_logged.add(name)
            try:
                from .proxy import _upstream_target
                _uh, _up_port = _upstream_target(upstream)
                self.log.info(
                    f"DoH {name}: using the configured HTTP upstream "
                    f"{_uh}:{_up_port} (direct resolver IPs are blocked "
                    "on this network)")
            except Exception:   # noqa: BLE001 — diagnostic only
                pass
        if mode == "host":
            # re-probe hourly: a resolver could ADD an IP SAN (cert
            # rotation) — without this, one bad cert day demoted a
            # resolver to SNI-visible for the whole install
            if time.time() - self._sni_mode_ts.get(name, 0) > 3600:
                self._sni_mode_ts[name] = time.time()
                mode = "ip"
        try:
            conn = _DoHConn(ip, dns_host, chunk=max(1, self.chunk),
                            keepalive=True, validate_by_ip=(mode == "ip"),
                            upstream=upstream, verify=verify)
            self._sni_mode[name] = mode
            return conn
        except ssl.SSLCertVerificationError:
            if mode != "ip":
                raise
            try:
                conn = _DoHConn(ip, dns_host, chunk=max(1, self.chunk),
                                 keepalive=True, validate_by_ip=False,
                                 upstream=upstream, verify=verify)
            except ssl.SSLCertVerificationError:
                if _TRUST_STATE != "empty":
                    raise
                # LOCAL TRUST GAP: this machine has no loadable root store
                # and a verified handshake is impossible for ANY SNI shape,
                # so certificate verification cannot succeed here — not
                # even for a browser. Keep the channel the user chose
                # (encrypted, to one of the five built-in resolver
                # addresses) rather than degrade to forgeable plaintext
                # DNS, and say so once per session with the repair steps.
                conn = _DoHConn(ip, dns_host, chunk=max(1, self.chunk),
                                 keepalive=True, validate_by_ip=False,
                                 upstream=upstream, verify=False)
                self._sni_mode[name] = "host"
                self._sni_mode_ts[name] = time.time()
                self._ctx_soft = getattr(self, "_ctx_soft", {})
                self._ctx_soft[name] = time.time()
                if not getattr(self, "_pin_warned", True):
                    self._pin_warned = True
                    self.log.warn(
                        "Secure DNS: this Windows install has no readable "
                        "root certificate store, so a resolver's "
                        "certificate cannot be verified. HookIP stays on "
                        "DoH to the five built-in resolver addresses "
                        "instead of falling back to plaintext DNS. Repair "
                        "the store with Windows Update or "
                        "'certutil -generateSSTFromWU' — the update check "
                        "is unaffected (it uses the pinned roots).")
                return conn
            self._sni_mode[name] = "host"
            self._sni_mode_ts[name] = time.time()
            if _TRUST_STATE == "empty":
                self._ctx_soft = getattr(self, "_ctx_soft", {})
                self._ctx_soft[name] = time.time()
            # VISIBLE, not a silent debug line: in 'host' mode the
            # resolver's NAME is sent in the ClientHello SNI — a
            # name-based DoH blocklist matches it. The user should know
            # which resolvers degrade (once per resolver per session).
            self.log.warn(f"DoH {name}: certificate has no IP SAN — "
                          "falling back to hostname SNI "
                          "(the resolver name is visible to the network; "
                          "SNI-less resolvers are preferred automatically)")
            return conn
        except ssl.SSLError as exc:
            # Some resolvers reject an SNI-less ClientHello with a TLS
            # alert (UNRECOGNIZED_NAME / handshake_failure) rather than a
            # certificate error. The old code propagated that and kept
            # circling the resolver as "down", so DoH appeared to do
            # nothing while plaintext silently took over. Retry ONCE with
            # the hostname SNI and cache the working mode.
            if mode != "ip":
                raise
            reason = str(getattr(exc, "reason", "") or "")
            if not ("ALERT" in reason.upper()
                    or "UNRECOGNIZED" in reason.upper()
                    or "HANDSHAKE_FAILURE" in reason.upper()):
                raise
            conn = _DoHConn(ip, dns_host, chunk=max(1, self.chunk),
                            keepalive=True, validate_by_ip=False,
                            upstream=upstream, verify=verify)
            self._sni_mode[name] = "host"
            self._sni_mode_ts[name] = time.time()
            self.log.warn(
                f"DoH {name}: SNI-less handshake rejected "
                f"({reason or 'TLS alert'}) — retrying with hostname SNI; "
                "SNI-less resolvers are preferred automatically")
            return conn

    def _doh_session(self, name, dns_host, ip):
        """Check out a pooled keep-alive connection with its per-connection
        lock HELD (release it after request() finishes via _release_doh).
        Parallel lookups to different hosts use different connections in the
        pool instead of serializing behind one TLS session; a new connection
        is created while slots are free (a slot is RESERVED under the lock
        before creation, so a burst of N parallel lookups can never open N
        TLS sessions to one resolver)."""
        while True:
            new_conn = None
            reserved = False
            with self._pool_lock:
                pool = self._pool.get(name, [])
                conns = []
                stale = []
                for c in pool:
                    # FIX: never treat a CHECKED-OUT connection as stale —
                    # healthy() keys off `used`, which another thread could
                    # see as expired mid-request. A conn whose _reqlock is
                    # held stays in the pool and is never closed here.
                    if c.healthy() or self._lock_held(c):
                        conns.append(c)
                    else:
                        stale.append(c)
                self._pool[name] = conns
            for c in stale:
                c.close()
            # check out an IDLE connection FIRST. The old order (reserve,
            # then look for an idle conn) leaked the reservation forever
            # when an idle conn was returned: on pool-max>1 tiers that
            # shrank the pool until len(conns)+pending >= max with an EMPTY
            # pool, and the wait branch then spun on sleep(0.01) forever.
            # LEAST-RECENTLY-USED order: the old always-conns[0] pick
            # hammered ONE connection while the others idled past the
            # ~25 s keep-alive window and were killed as stale — bursts
            # then re-paid TLS handshakes for conns that never got used.
            for conn in sorted(conns, key=lambda c: c.used):
                if conn._reqlock.acquire(blocking=False):
                    conn.used = time.time()   # refresh at checkout
                    return conn
            # no idle conn: NOW reserve a creation slot. Check + increment
            # in ONE lock section — split sections let N threads all pass
            # the same check.
            with self._pool_lock:
                if len(self._pool.get(name, [])) + \
                        self._pending.get(name, 0) < self._pool_max:
                    self._pending[name] = self._pending.get(name, 0) + 1
                    reserved = True
            # CONFLICT FIX: connection setup (TCP+TLS, up to ~3.5 s) must NOT
            # happen while holding _pool_lock — every other resolver's checkout
            # would stall behind it. Create outside, register after (the
            # slot was reserved under the lock BEFORE creating).
            if reserved:
                # THE RESERVATION IS RELEASED ON EVERY PATH, INCLUDING A
                # RAISE FROM INSIDE THE CERT-VERIFICATION HANDLER. An
                # exception raised inside `except SSLCertVerificationError`
                # is NOT caught by the sibling `except BaseException`
                # below: a ValueError from the unverified retry used to
                # leak _pending[name] forever, and once a low-tier pool
                # (max 1) hit the leak the wait branch spun in
                # time.sleep(0.01) with no timeout - every DoH lookup
                # hung for the rest of the session.
                _released = False

                def _release_slot():
                    nonlocal _released
                    if not _released:
                        _released = True
                        with self._pool_lock:
                            self._pending[name] -= 1

                try:
                    try:
                        new_conn = self._new_conn(name, ip, dns_host)
                    except ssl.SSLCertVerificationError as exc:
                        # LOCAL TRUST GAP: every verified shape failed and
                        # the store could not be loaded, so there is no
                        # verification this machine could ever pass — not
                        # for this resolver, not for any host it looks up.
                        # DoH is the only encrypted path (the alternative is
                        # forgeable plaintext DNS), the resolver is one of
                        # the five built-in addresses, and _open_conn already
                        # has the repair note: keep the channel, explicitly
                        # unverified, and remember it so only the FIRST
                        # checkout of a resolver pays for the probe.
                        if _TRUST_STATE != "empty":
                            raise
                        from . import doh as _self_mod
                        conn_cls = getattr(_self_mod, "_DoHConn", None)
                        if conn_cls is None:
                            raise
                        try:
                            new_conn = conn_cls(ip, dns_host,
                                                 chunk=max(1, self.chunk),
                                                 keepalive=True,
                                                 validate_by_ip=False,
                                                 upstream=self._doh_upstream(),
                                                 verify=False)
                        except TypeError:
                            # a stand-in without the verify switch (only test
                            # doubles): the verified failure stands
                            raise exc
                        except (OSError, ssl.SSLError, ValueError):
                            raise exc
                        self._ctx_soft = getattr(self, "_ctx_soft", {})
                        self._ctx_soft[name] = time.time()
                except BaseException:
                    _release_slot()
                    raise
                try:
                    new_conn._reqlock.acquire()   # we just built it — ours
                    with self._pool_lock:
                        # decrement + append in ONE section: split, a gap
                        # shows a slot free that is about to be filled again
                        _released = True
                        self._pending[name] -= 1
                        self._pool.setdefault(name, []).append(new_conn)
                except BaseException:
                    _release_slot()
                    raise
                new_conn.used = time.time()   # refresh at checkout
                return new_conn
            # all slots busy and pool full — wait for the first conn
            with self._pool_lock:
                conns = self._pool.get(name, [])
                fallback = conns[0] if conns else None
            if fallback is None:
                # every slot is reserved-but-not-yet-registered: spinning
                # here would burn CPU at full speed for up to 3.5 s while
                # the other thread completes its TLS handshake (worst on
                # the low hardware tier, 1 conn per resolver + hedging)
                time.sleep(0.01)
                continue
            if not fallback._reqlock.acquire(timeout=4):
                time.sleep(0.01)
                continue          # race: slot freed or conn died — re-scan
            if not fallback.healthy():
                fallback._reqlock.release()
                self._drop_doh_session(name, fallback)
                continue
            fallback.used = time.time()           # refresh at checkout
            return fallback

    def _lock_held(self, conn):
        """True when conn._reqlock is currently held (in use by a lookup).
        Non-blocking test — safe to call while holding _pool_lock."""
        if conn._reqlock.acquire(blocking=False):
            conn._reqlock.release()
            return False
        return True

    def _release_doh(self, conn):
        conn._reqlock.release()

    def _drop_doh_session(self, name, conn):
        with self._pool_lock:
            pool = self._pool.get(name)
            if pool and conn in pool:
                pool.remove(conn)
        conn.close()

    # ------------------------------------------------------------------
    def resolve(self, host, qtype=dnsmsg.TYPE_A):
        # rstrip(".") canonicalizes the FQDN trailing-dot form: encode_query
        # strips it before encoding and parse_response ignores it when
        # matching, but the CACHE KEYS used to keep it — 'example.com.'
        # and 'example.com' were two entries (double lookups, and a cached
        # negative for one did not serve the other)
        host = host.strip("[]").lower().rstrip(".")
        if any(ord(c) > 127 for c in host):
            # CANONICAL CACHE KEY: a Unicode hostname and its punycode
            # equivalent are the same DNS name. Without this, a browser
            # (punycode on the wire) and a caller passing the Unicode
            # form used two cache entries and duplicated every lookup.
            # dnsmsg.idna_name encodes LABEL BY LABEL: a whole-name
            # encode() refuses a valid 64-byte label while the wire query
            # below accepts it (dnsmsg.encode_query never fails), so the
            # two could disagree about the same name.
            host = dnsmsg.idna_name(host)
        if not host:
            raise ResolveError("empty host")
        if _is_ip(host):
            return [host]

        now = time.time()
        # the cache keys are (host, QTYPE): the old host-only key served
        # A records for an AAAA query (and let an AAAA negative poison the
        # A lookups of the same name)
        key = (host, qtype)
        self._memo_hit(key)
        with self._lock:
            neg = self._neg_cache.get(key)
            if neg and neg[0] > now:
                # reason stored with the entry (NXDOMAIN / NODATA / sinkhole) —
                # the old code always said 'NXDOMAIN' even when it wasn't
                raise ResolveError(f"{host}: {neg[1]} (cached)")
            hit = self._cache.get(key)
            if hit and hit[0] > now:
                cached = list(hit[1])
                if any(is_sinkhole(ip) or is_filter_blockpage(ip)
                       for ip in cached):
                    # A block-page/sinkhole address cached by an older
                    # build (or a race) must never be served as a real
                    # destination; drop it and resolve again.
                    self._cache.pop(key, None)
                else:
                    return cached

        # In-flight coalescing: browsers open many parallel connections to
        # the same host — without this, each connection triggers its own
        # full DoH resolver rotation. Follows wait for the first lookup.
        # KEYED BY (host, qtype): a host-only key made an AAAA lookup wait
        # behind (and take over) an unrelated in-flight A lookup for the
        # same name — cross-type checks (AAAA-only names) then paid the
        # full rotation twice.
        inflight_key = (host, qtype)
        ev = None
        while True:
            with self._inflight_lock:
                ev = self._inflight.get(inflight_key)
                if ev is None:
                    self._inflight[inflight_key] = threading.Event()
                    break
            ev.wait(6.0)
            now = time.time()
            with self._lock:
                neg = self._neg_cache.get(key)
                if neg and neg[0] > now:
                    raise ResolveError(f"{host}: {neg[1]} (cached)")
                hit = self._cache.get(key)
                if hit and hit[0] > now:
                    return list(hit[1])
            # wait expired with no result — loop and take over if needed

        try:
            return self._lookup_uncached(host, qtype, time.time())
        finally:
            with self._inflight_lock:
                ev = self._inflight.pop(inflight_key, None)
            if ev:
                ev.set()

    def _memo_hit(self, key):
        """Answer a JUST-failed lookup from memory instead of re-probing.

        A game launcher opens several sockets at once and retries twice a
        second: without this, every one of those connections re-ran the
        whole DoH -> TCP -> UDP -> system chain (up to ~10 s each), and the
        app looked frozen rather than 'refused'. The memo lives THREE
        seconds - one retry burst - so a recovered network is noticed
        immediately after it. Only an empty answer (no resolver's ANSWER
        was usable) is memorized here; NXDOMAIN/NODATA verdicts already
        have their own, evidence-gated cache entries.
        """
        ts = time.time()
        with self._lock:
            exp = self._miss_seen.get(key)
            if exp:
                if exp > ts:
                    raise ResolveError(
                        f"{key[0]}: DNS could not supply an address a "
                        "moment ago (no resolver's answer was usable)")
                self._miss_seen.pop(key, None)

    def _note_miss(self, key, ts):
        """Remember an empty answer for 3 s (bounded map)."""
        with self._lock:
            if len(self._miss_seen) > 256 and key not in self._miss_seen:
                for k in [k for k, exp in self._miss_seen.items()
                          if exp <= ts]:
                    self._miss_seen.pop(k, None)
                while len(self._miss_seen) > 256:
                    self._miss_seen.pop(next(iter(self._miss_seen)), None)
            self._miss_seen[key] = ts + 3.0

    _ALT_MAX_HOSTS = 256        # bounded like the other per-host maps
    _ALT_TTL = 120.0            # geo edges rotate — a stale edge is worse
                                # than no alternate (one wasted connect slot)
    _ALT_PER_HOST = 6

    def _record_alt_addrs(self, host, ips):
        """Merge a positive DoH answer into the alternate-address pool.
        Bounded: oldest hosts evicted past _ALT_MAX_HOSTS; per host the
        newest _ALT_PER_HOST addresses; entries expire after _ALT_TTL.
        Never raises (best-effort bookkeeping on the hot lookup path)."""
        try:
            now = time.time()
            with self._lock:
                for h in [h for h, e in self._alt_addrs.items()
                          if e[0] <= now]:
                    self._alt_addrs.pop(h, None)
                cur = self._alt_addrs.get(host)
                merged = list(dict.fromkeys(
                    (list(cur[1]) if cur else []) + list(ips)))[: self._ALT_PER_HOST]
                self._alt_addrs[host] = (now + self._ALT_TTL, merged)
                while len(self._alt_addrs) > self._ALT_MAX_HOSTS:
                    oldest = min(self._alt_addrs, key=lambda h: self._alt_addrs[h][0])
                    self._alt_addrs.pop(oldest, None)
        except Exception:          # noqa: BLE001 — never break a lookup
            pass

    def alt_positive(self, host):
        """Alternate addresses recently seen for `host` from OTHER DoH
        resolvers' positive answers (the hedged race discards the
        non-winning answers — geo-DNS services answer different regional
        edges per resolver region, so these are real addresses of the
        same service). Returns a fresh COPY list; expired entries are
        dropped. The caller still filters what it already tried and the
        client's own TLS still validates the result."""
        now = time.time()
        with self._lock:
            entry = self._alt_addrs.get(host)
            if entry and entry[0] > now:
                return list(entry[1])
            if entry:
                self._alt_addrs.pop(host, None)
        return []

    def query_other_edges(self, host, qtype=dnsmsg.TYPE_A,
                          max_resolvers=2):
        """Explicitly ASK the other resolvers for `host`'s address when
        the resolved edge just died and the alternate pool is empty.

        WHY: the hedged race only collects discarded answers when the
        first attempt is slow enough to trigger the 0.4 s hedge — for
        hosts where every resolver agrees on one geo edge (Roblox's
        clientsettingscdn storm in the wild: only ControlD ever answered,
        all resolvers say the same dead edge) the pool stays empty and
        the alternates fix had nothing to race. This asks up to
        `max_resolvers` resolvers DIRECTLY (pooled connections, breaker
        bookkeeping normal) without touching the answer cache — the
        primary answer stands; what comes back differently are the other
        regions' edges, merged into the alternate pool. Return the
        distinct addresses that are NOT the cached answer."""
        host = (host or "").strip("[]").lower().rstrip(".")
        if not host:
            return []
        now = time.time()
        with self._lock:
            hit = self._cache.get((host, qtype))
        won = list(hit[1]) if (hit and hit[0] > now) else []
        query = dnsmsg.encode_query(host, qtype)
        n = len(RESOLVERS)
        found = []
        asked = 0
        for i in range(n):
            if asked >= max_resolvers or len(found) >= 3:
                break
            name, dns_host, ip = RESOLVERS[(self._start_idx + i) % n]
            asked += 1
            try:
                kind, msg, _note = self._doh_attempt(
                    name, dns_host, ip, host, qtype, query)
            except Exception:      # noqa: BLE001 — best effort only
                continue
            if kind != "pos":
                continue
            for a in msg:          # msg IS the ips list on a positive
                if a not in won and a not in found:
                    found.append(a)
        if found:
            self._record_alt_addrs(host, found)
        return found

    def _compact_caches_locked(self, now):
        """Enforce BOTH cache caps and prune bookkeeping. Caller holds
        _lock. Used on every positive AND negative write — negative writes
        used to bypass this entirely, so a dead-domain storm could grow
        _neg_cache without bound."""
        cap = profile().cache_cap
        neg_cap = profile().neg_cache_cap
        # the adaptive tuner may have capped them below the tier values
        # (perf.apply_limits -> _set_cached_profile_caps): honour the
        # smaller number so a tightened profile actually frees RAM
        if _PROFILE_CAP_OVERRIDE is not None:
            cap = min(cap, _PROFILE_CAP_OVERRIDE[0])
            neg_cap = min(neg_cap, _PROFILE_CAP_OVERRIDE[1])
        # Keep room for the entry the caller is ABOUT to insert: trimming
        # only when len > cap let a full cache become cap+1 forever, and
        # the old cap//2 eviction threw away half the cache on every
        # overflow (needless re-lookups). Keep cap-1, then insert.
        keep = max(0, cap - 1)
        if len(self._cache) >= cap:
            alive = {(h, q): e for (h, q), e in self._cache.items()
                     if e[0] > now}
            if len(alive) > keep:
                alive = dict(sorted(alive.items(), key=lambda kv: kv[1][0],
                                    reverse=True)[:keep])
            self._cache = alive
        neg_keep = max(0, neg_cap - 1)
        if len(self._neg_cache) >= neg_cap:
            alive_neg = {h: e for h, e in self._neg_cache.items()
                         if e[0] > now}
            if len(alive_neg) > neg_keep:
                alive_neg = dict(sorted(alive_neg.items(),
                                        key=lambda kv: kv[1][0],
                                        reverse=True)[:neg_keep])
            self._neg_cache = alive_neg
        if len(self._stale_since) > 256:
            self._stale_since = {h: t for h, t in self._stale_since.items()
                                 if now - t <= self._STALE_MAX}
        if len(self._nx_flip_warned) > 256:
            self._nx_flip_warned = {h: t for h, t in
                                    self._nx_flip_warned.items()
                                    if now - t <= 600}
        # SAME BOOKKEEPING FOR THE SPOOF-WARN THROTTLE: it is one entry per
        # OFFENDING HOST, so a poisoned/blocklisting network could grow it
        # without bound for the life of the process (a slow RAM leak in the
        # resolver, right where memory matters least).
        if len(self._spoof_warned) > 256:
            self._spoof_warned = {h: t for h, t in
                                  self._spoof_warned.items()
                                  if now - t <= 600}

    def _store_positive(self, host, qtype, expiry, ips, fresh=True):
        """Insert a positive answer. A fresh answer CLEARS a conflicting
        negative for the SAME (host, type): the negative-wins lookup order
        made a stale NXDOMAIN shadow a newer working answer until its ttl
        ended."""
        with self._lock:
            if fresh:
                self._stale_since.pop((host, qtype), None)
            if fresh and qtype in (dnsmsg.TYPE_A, dnsmsg.TYPE_AAAA):
                # NXDOMAIN is NAME-level: a working answer disproves it
                # for the OTHER record type too. Leaving the AAAA negative
                # shadowed a host whose A lookup had just succeeded.
                for qt in (dnsmsg.TYPE_A, dnsmsg.TYPE_AAAA):
                    self._neg_cache.pop((host, qt), None)
                    self._stale_since.pop((host, qt), None)
                    # a real answer ends the 'just missed' memo as well, or
                    # the next lookup is told the name is unanswerable
                    self._miss_seen.pop((host, qt), None)
            else:
                self._neg_cache.pop((host, qtype), None)
            # trim BEFORE inserting: the eviction rule keeps cap//2 of the
            # freshest OLD entries, then the new answer makes it cap//2+1.
            # Trimming after insert could drop a still-useful entry just
            # because the new one made the table one over the cap.
            self._compact_caches_locked(time.time())
            self._cache[(host, qtype)] = (expiry, list(ips))

    def _store_negative(self, host, qtype, expiry, reason,
                        drop_positive=True, name_level=False):
        """Insert a negative verdict. A VERIFIED verdict removes the
        conflicting positive entry (otherwise cache_stats counts a dead
        entry and the old address could resurrect when the negative
        expires). A transient outage must KEEP the expired positive so
        serve-stale can still use it.

        NXDOMAIN is NAME-level: both A and AAAA positives/negatives for
        the name are cleared/replaced, so a stale AAAA record cannot
        outlive an NXDOMAIN A verdict (NODATA stays type-specific).
        """
        keys = [(host, qtype)]
        if name_level and qtype in (dnsmsg.TYPE_A, dnsmsg.TYPE_AAAA):
            keys = [(host, dnsmsg.TYPE_A), (host, dnsmsg.TYPE_AAAA)]
        with self._lock:
            if drop_positive:
                for key in keys:
                    self._cache.pop(key, None)
                    # a stored verdict ends any 'just missed' memo
                    self._miss_seen.pop(key, None)
            self._compact_caches_locked(time.time())
            for key in keys:
                self._neg_cache[key] = (expiry, reason)
    def _serve_stale(self, host, qtype, now):
        """Serve the recently-expired DoH answer for (host, qtype) when one
        is still inside the staleness window: re-cache it at ttl 30 and
        return the ips — or None when nothing usable is left (or the
        total-staleness cap, measured from the FIRST serve, has fired).
        Used in TWO places: BEFORE the plaintext fallbacks (the last
        TLS-authenticated answer beats a fresh, forgeable plaintext one
        when DoH itself is being tampered with) and as the final
        total-failure fallback (RFC 8767 flavored)."""
        with self._lock:
            entry = self._cache.get((host, qtype))
            if not (entry and now < entry[0] + self._STALE_MAX):
                return None
            if any(is_sinkhole(ip) or is_filter_blockpage(ip)
                   or learned_blockpage(ip) for ip in entry[1]):
                # Never stretch a filter block page as a stale answer.
                self._cache.pop((host, qtype), None)
                return None
            since = self._stale_since.get((host, qtype))
            if since is not None and now - since > self._STALE_MAX:
                # total-staleness cap: each serve re-caches with ttl 30,
                # which would stretch the window forever — after
                # STALE_MAX since the first serve, the answer is DONE.
                # The old code only popped the STAMP: the very next
                # lookup found `since is None`, stamped a fresh window,
                # and served stale for ANOTHER STALE_MAX — the cap did
                # not cap anything. Drop the entry itself (the answer is
                # now simply expired, like any other); a fresh DoH
                # answer re-populates everything.
                self._stale_since.pop((host, qtype), None)
                self._cache.pop((host, qtype), None)
                return None
            if since is None:
                self._stale_since[(host, qtype)] = now
            ips = list(entry[1])
            self._neg_cache.pop((host, qtype), None)
            self._compact_caches_locked(now)
            self._cache[(host, qtype)] = (now + 30, ips)
        return ips

    def _plain_fallback_warn(self, host, source):
        """Secure-DNS degradation notice: DoH was on but could not answer,
        and the address came from plaintext DNS. Logged as WARN (throttled
        to one entry per 5 minutes — per-host detail stays at debug).
        Also marks the resolver DEGRADED so the dashboard badge shows it
        and the recovery (a DoH answer after a plaintext one) gets its
        own one-time log.ok — degradation was always warned, recovery
        used to be silent."""
        with self._lock:
            self._plain_fallback_count += 1
            self._doh_degraded = True
            self._last_source = source
            last = self._last_plain_warn
        if time.time() - last <= 300:
            self.log.debug(f"plaintext {source} DNS resolved {host} "
                           "(DoH unavailable — warn throttled)")
            return
        with self._lock:
            self._last_plain_warn = time.time()
        self.log.warn(
            f"Secure DNS (DoH) unreachable — {host} was resolved via "
            f"plaintext {source.upper()} DNS, which is visible to the "
            "network. HookIP keeps trying DoH for new lookups; if this "
            "repeats on every lookup, this network is blocking DoH.")

    def _note_doh_healthy(self):
        """A TLS-authenticated DoH answer just succeeded. If the resolver
        was degraded (plaintext fallbacks in use), log the recovery ONCE —
        the new log action the dashboard used to lack: the user saw DoH
        go down (WARN) but never saw it come back."""
        with self._lock:
            degraded = self._doh_degraded
            n = self._plain_fallback_count
            self._last_source = "doh"
            if degraded:
                self._doh_degraded = False
                self._plain_fallback_count = 0
        if degraded:
            self.log.ok(
                f"Secure DNS (DoH) is answering again — {n} lookup(s) were "
                "served by plaintext DNS while it was down. Encrypted "
                "resolution is protecting your traffic once more.")

    def secure_dns_status(self):
        """Snapshot for the live dashboard's Secure-DNS badge: whether DoH
        is enabled, currently degraded (plaintext fallbacks in use), how
        many lookups plaintext served while degraded, how many domains
        are force-bypassed to plain DNS, and how many tamper-evidence
        events (sudden NXDOMAINs) have been seen this session."""
        # DNS filter product detection is a registry read; keep it OUTSIDE
        # the resolver lock - and MEMOISE it (see _machine_filter_state):
        # the walk enumerates every network interface, and the dashboard
        # badge asked for it on every tick.
        filter_dns, product = self._machine_filter_state()
        nrpt, sys_doh = [], ""
        try:
            nrpt, sys_doh = self._windows_dns_env()
        except Exception:      # noqa: BLE001 — best effort only
            pass
        # WHERE THE FILTER SITS (doh.filter_position): the one-line
        # "detected" text names a product; this says if it is the device's
        # own resolver, a Windows policy, or a box upstream. The self-name
        # probe is a NETWORK call, so it is served from a background memo -
        # the dashboard asks for this snapshot on every tick and must never
        # wait on DNS.
        position, pos_reason = "", ""
        try:
            # ASK WHAT THE MACHINE SAYS, not what is already known. This
            # block used to be gated on `filter_dns or product or nrpt or
            # sys_doh or self._network_intercepted`, which skipped the
            # position on exactly the network it is FOR: a router/DHCP
            # resolver (1.1.1.1, 192.168.1.1 - no product name, no policy)
            # that DOES filter. filter_position() answers that case with
            # "cannot be told yet", which is the honest label and is what
            # tells the badge tick to measure it.
            servers = machine_dns_servers()
            probed = self._pos_probe_get(servers)   # None until measured
            if probed is None and not self._network_intercepted:
                # NO MEMO YET: schedule the measurement and pass NO probe
                # this time (None = offline). Passing the memo object here
                # would RACE the worker that was just started - and passing
                # a plain callable (an earlier version) made the very
                # first tick of a session pay the whole probe budget on the
                # UI thread. The next tick reads the filled memo.
                self._pos_probe_async(servers)
            position, pos_reason = filter_position(
                servers, nrpt, sys_doh, bool(self._network_intercepted),
                probe=probed, block_ips=blockpage_addresses())
        except Exception:      # noqa: BLE001 - a label, never a blocker
            position, pos_reason = "", ""
        with self._lock:
            bypassed = sum(1 for exp, _r in self._doh_bypass.values()
                           if exp > time.time())
            return {
                "doh_enabled": bool(self.cfg.doh_enabled),
                "degraded": self._doh_degraded,
                "plaintext_fallbacks": self._plain_fallback_count,
                "bypassed": bypassed,
                "tamper_events": self._tamper_events,
                "blockpage_drops": self._blockpage_drops,
                "spoof_drops": self._spoof_drops,
                "filter_dns": filter_dns,
                "filtered_dns": bool(filter_dns),
                # WHICH filter family this device is configured for: a
                # commercial filter's own resolver address (NextDNS,
                # ControlD), the Cisco/OpenDNS ranges, and whether Windows
                # answers DNS outside HookIP (NRPT policy rules, the system
                # DoH policy). Never "bypassed" - named, so a blocked site
                # points at the device instead of at HookIP.
                "filter_product": product,
                "nrpt_rules": list(nrpt),
                "system_doh": sys_doh,
                "intercepted": self._network_intercepted,
                # WHERE it sits (doh.POS_*) and the sentence that says so
                "filter_position": position,
                "filter_position_reason": pos_reason,
                "last_source": self._last_source,
                # encrypted ANSWERS this session (per-resolver successes
                # were already counted for Diagnostics; expose the total so
                # the badge tooltip can prove DoH is doing actual work).
                "encrypted_answers": sum(self.verbose_stats.values()),
            }

    def _cross_type_fallback(self, host, qtype, now, doh_note,
                             bypass_doh, verified_neg, reason, neg_ttl):
        """A/AAAA last chance: the OTHER record type may have addresses.

        A name can be AAAA-only (the A query is a verified NODATA from
        every provider) or A-only. Asking the other type before
        reporting a dead domain is what turns a false "no addresses"
        into a working site.

        ONE function instead of a second copy of the DoH/TCP/UDP/system
        chain inside the resolver: the copies had already drifted - after
        a verified negative from TCP the old blocks still asked UDP and
        the system resolver, so a poisoned plaintext answer could override
        an authoritative NXDOMAIN.

        Returns (ips, ttl, source, verified_neg, reason, neg_ttl): the
        merged both-types verdict REPLACES the caller's reason and ttl.
        Never raises a verified negative: a name-level NXDOMAIN here is
        recorded and returned so the caller keeps the 300 s verdict.
        """
        other = (dnsmsg.TYPE_AAAA if qtype == dnsmsg.TYPE_A
                 else dnsmsg.TYPE_A)
        other_note = None
        ips, ttl, source = [], 120, None
        try:
            if self.cfg.doh_enabled and not bypass_doh:
                ips, ttl, other_note = self._via_doh(host, other)
                if ips:
                    source = "doh"
                    self._note_doh_healthy()
        except VerifiedNegative as exc:
            # NXDOMAIN is NAME-level: the cross-type lookup
            # confirming it is a VERDICT, not noise. The generic
            # (ResolveError, OSError) catch below used to swallow
            # it into ips=[] — the verified 300-s ttl and the
            # honest message were lost, and the entry stayed at
            # the primary's brief 60-s unconfirmed ttl.
            ips, other_note = [], str(exc)
            verified_neg = verified_neg or str(exc)
            self._store_negative(
                host, qtype, now + 300,
                str(exc).split(": ", 1)[-1],
                name_level="NXDOMAIN" in str(exc))
        except (ResolveError, OSError):
            ips, other_note = [], None
        other_verdict = bool(other_note and (
            ("NODATA" in other_note
             and "verified via DoH" in other_note)
            or ("NXDOMAIN" in other_note
                and "verified" in other_note)))
        if not ips and not other_verdict:
            # ONE plaintext chain, in the same order as the primary path:
            # TCP second opinion -> UDP -> system. The three copies this
            # replaces had drifted apart: after a verified negative from
            # TCP the old blocks still went on to UDP/system, so a
            # poisoned plaintext answer could override a verified verdict.
            for kind in ("tcp", "udp", "system"):
                try:
                    if kind == "tcp":
                        ips, ttl = self._via_tcp_dns(
                            host, other,
                            doh_nx_vote=bool(
                                other_note
                                and other_note.startswith(
                                    "NXDOMAIN (unconfirmed")))
                    elif kind == "udp":
                        ips, ttl = self._via_udp_dns(host, other)
                    else:
                        # DELIBERATE: the system leg stays available here
                        # even for a public-LOOKING name. A corporate
                        # split-horizon intranet name (wiki.corp.example.com)
                        # exists ONLY on the company resolver, and DoH
                        # legitimately answers NODATA for it; refusing the
                        # system leg would break the intranet on exactly the
                        # networks HookIP is for. The poisoning guard below
                        # still vets the ANSWER (private ranges are accepted
                        # only when DoH itself answered).
                        ips, ttl = self._via_system(host, other)
                    if ips:
                        source = kind
                        break
                except VerifiedNegative as exc:
                    # NAME-level verdict: record it and STOP - asking the
                    # remaining plaintext transports after an authoritative
                    # NXDOMAIN is how a poisoned UDP answer used to win.
                    ips = []
                    verified_neg = verified_neg or str(exc)
                    other_note = str(exc)
                    self._store_negative(
                        host, qtype, now + 300,
                        str(exc).split(": ", 1)[-1],
                        name_level="NXDOMAIN" in str(exc))
                    break
                except (ResolveError, OSError):
                    ips = []
        if ips:
            ips = [ip for ip in ips if not is_sinkhole(ip)]
        if ips:
            # the negative mark above is WRONG now (a working
            # address exists) - clear it or resolve() would report
            # a cached negative while the positive cache below is
            # written with real addresses
            with self._lock:
                self._neg_cache.pop((host, qtype), None)
        elif other_note and "NXDOMAIN" not in other_note:
            # both types answered-empty: one honest merged verdict
            other_kind = "AAAA" if qtype == dnsmsg.TYPE_A else "A"
            # Promote DoH NODATA for private hosts now that all
            # plaintext fallbacks have been exhausted (split-horizon
            # was already checked via TCP/UDP/system above).
            if (not verified_neg and doh_note
                    and "NODATA" in doh_note
                    and "verified via DoH" in doh_note):
                verified_neg = doh_note
            if verified_neg and "(" in verified_neg:
                kind = ("no A or AAAA records"
                        if qtype == dnsmsg.TYPE_A
                        else "no AAAA or A records")
                reason = f"{kind} ({verified_neg.split('(', 1)[1]}"
                if not reason.endswith(")"):
                    reason += ")"
                neg_ttl = 300
            elif verified_neg:
                reason = f"{reason}; {other_kind} check: {other_note}"
                neg_ttl = 120
            else:
                # primary lookups were network-dead, but the cross
                # type was answered-empty — say both halves
                reason = (f"{reason} ({other_kind} lookup answered "
                          f"empty: {other_note})")
                neg_ttl = 60
            self._store_negative(
                host, qtype, now + neg_ttl, reason,
                drop_positive=bool(
                    verified_neg
                    and not str(verified_neg).lower().startswith("error")
                    and "unconfirmed" not in verified_neg),
                name_level="NXDOMAIN" in str(verified_neg))
        return ips, ttl, source, verified_neg, reason, neg_ttl


    def _plain_usable(self, host, ips):
        """Drop filter/poison values a PLAINTEXT leg answered with.

        Returns (kept, kind). A leg that answered with a sinkhole, a
        DNS-filter block page or an impossible (spoofed) address answered
        ABOUT THE FILTER, not about the name - so the chain must be
        allowed to ask the NEXT transport. The single vetting pass at the
        END of the chain let one intercepted port-53 answer end the whole
        lookup: UDP and the system resolver were never asked, and the
        domain was refused with 'the network's DNS filter answered' even
        though another transport could resolve it. That is exactly how a
        school's filtered hostname made unrelated lookups fail. `kind`
        is None when nothing was dropped; the caller keeps it so the
        final refusal still names the real blocker.
        """
        kept, dropped = [], []
        for ip in ips or ():
            if is_sinkhole(ip):
                dropped.append(ip)
            elif is_filter_blockpage(ip):
                dropped.append(ip)
            elif _is_impossible_ip(ip):
                dropped.append(ip)
            else:
                kept.append(ip)
        kind = None
        if dropped:
            if any(is_filter_blockpage(ip) for ip in dropped):
                kind = "blockpage"
                with self._lock:
                    self._blockpage_drops += 1
            elif any(is_sinkhole(ip) for ip in dropped):
                kind = "sinkhole"
            else:
                kind = "impossible"
            self.log.debug(
                f"resolve {host}: a plaintext DNS leg answered with "
                f"filter/poison address(es) {', '.join(dropped)} - asking "
                "the next transport instead of refusing the name")
        return kept, kind

    def _vet_answers(self, host, qtype, ips, source, doh_note,
                    verified_neg, now):
        """Drop answers an on-path attacker / DNS filter could have made.

        FOUR GUARDS, ONE PLACE (the resolver body used to carry them
        inline between the fallback chain and the secure-DNS notice):
          1. rebinding/poisoning - a plaintext answer for a public name
             that points into a private range;
          2. sinkhole - 0.0.0.0-style block answers;
          3. DNS-filter block page - Cisco Umbrella/OpenDNS pages;
          4. impossible addresses - multicast/broadcast/reserved.
        Returns the surviving addresses or raises the honest reason;
        never returns an unfiltered list.
        """
        # ANTI-REBINDING / POISONING GUARD: a PLAINTEXT answer (TCP/UDP/
        # system — every path an on-path attacker can forge) for a
        # public-looking hostname that points into a PRIVATE range is
        # almost certainly an attack: DNS rebinding, a poisoned record, or
        # a captive portal hijacking the name. DoH answers are TLS-
        # authenticated and cannot be forged on path, so this guard
        # applies to the plaintext fallbacks only. LAN-plausible names
        # (single-label, .local/.lan style, excluded domains) keep their
        # private answers.
        # WHY "system" IS EXEMPT (deliberate, not an oversight): the OS
        # resolver is the machine's OWN configured policy - corporate VPN
        # split-DNS and hosts-file overrides legitimately return RFC1918
        # for names that look public, and dropping those breaks intranet
        # sites on exactly the networks HookIP is most useful on. The
        # poison VALUES (0.0.0.0 / multicast / reserved) are still refused
        # for system answers by the impossible-answer guard, and system
        # answers are never cached longer than 60 s.
        # SPLIT-HORIZON FIX: the guard applies ONLY when DoH produced NO
        # verdict at all (doh_note None AND no DoH-driven verified
        # negative) — i.e. DoH was genuinely unreachable. When DoH itself
        # answered NXDOMAIN/NODATA, a corporate split-horizon name that
        # exists only on the company resolver (answering 10.x over
        # plaintext) must be ACCEPTED, not refused as 'poisoning'.
        # A single unconfirmed NXDOMAIN/NODATA DoH VOTE ("single
        # resolver"/"unconfirmed") is not a DoH verdict — it must not
        # bypass the plaintext private-range guard.
        doh_answered = (verified_neg is not None
                        or (doh_note is not None
                            and "unconfirmed" not in str(doh_note)
                            and "single resolver" not in str(doh_note)))
        # ("stale" answers ARE DoH answers — TLS-authenticated when they
        # were cached — so they are exempt from the plaintext-only guard)
        if (self.cfg.doh_enabled and not doh_answered
                and source not in ("doh", "stale", None)
                and source != "system"
                and ips and _public_hostname(host, getattr(self.cfg, "excluded", ()) or ())):
            priv = [ip for ip in ips if _is_private_ip(ip)]
            if priv and len(priv) == len(ips):
                # SHORT TTL: this is evidence about the NETWORK (a
                # hijacked/hostile answer), not a verdict about the name.
                # The old 120 s negative kept refusing a working site for
                # two minutes after the portal/filter stopped hijacking
                # it - one poisoned lookup looked like a dead domain.
                self._store_negative(
                    host, qtype, now + 10,
                    "plaintext answer pointed into a private range "
                    "(possible poisoning)")
                raise ResolveError(
                    f"no addresses for {host} (plaintext {source.upper()} "
                    "DNS answered with private-range address(es) — dropped "
                    "as possible DNS rebinding/poisoning)")
            if priv:
                ips = [ip for ip in ips if not _is_private_ip(ip)]
                self.log.warn(
                    f"plaintext {source.upper()} DNS answered {host} with "
                    f"{len(priv)} private-range address(es) — dropped as "
                    "possible DNS rebinding/poisoning")

        blocked = [ip for ip in ips if is_sinkhole(ip)]
        if blocked:
            ips = [ip for ip in ips if not is_sinkhole(ip)]
            self.log.debug(f"resolve {host}: dropped sinkhole answer(s) {', '.join(blocked)}")
            if not ips:
                # SHORT TTL (see the private-range guard): a sinkhole is a
                # network verdict, not a missing domain.
                self._store_negative(
                    host, qtype, now + 10,
                    "all resolvers returned a sinkhole")
                raise ResolveError(f"no addresses for {host} (all resolvers returned a sinkhole)")
        # DNS-FILTER BLOCK PAGES: a plaintext answer from Cisco Umbrella /
        # OpenDNS infrastructure is the network's 'blocked' page — the app
        # connecting there just sees a TLS failure to a server that was
        # never the site. Drop them and say WHAT is blocking instead of
        # caching a fake answer for minutes.
        blockpage = [ip for ip in ips if is_filter_blockpage(ip)]
        if blockpage:
            # THE NETWORK IS INTERCEPTED (see _system_is_local_authority):
            # a plaintext answer that IS a block page proves port 53 is
            # rewritten here, whatever else happens to this lookup.
            self._network_intercepted = True
            ips = [ip for ip in ips if not is_filter_blockpage(ip)]
            self.log.debug(
                f"resolve {host}: dropped DNS-filter block page "
                f"answer(s) {', '.join(blockpage)}")
            if not ips:
                with self._lock:
                    self._blockpage_drops += 1
                self._stamp_negative(
                    host, qtype, now, 10,
                    "the network's DNS filter answered with its block page")
                raise ResolveError(
                    f"no addresses for {host} (the network's DNS filter — "
                    "Cisco Umbrella/OpenDNS — answered with its block page; "
                    "it is filtering this domain's DNS)")
        # LEARNED BLOCK PAGE (see note_blockpage_address): the same verdict
        # for a filter whose address is not in a known range - a network
        # that refuses every other resolver and rewrote this answer too.
        # One sighting may still be a misconfigured site, so a name is only
        # called filtered here once the address has been announced TWICE
        # (or the answer carries the filter's block-page CNAME).
        learned = [ip for ip in ips
                   if learned_blockpage(ip, count_only=True)
                   or (not doh_answered and learned_blockpage(ip))]
        if learned:
            self._network_intercepted = True
            ips = [ip for ip in ips if ip not in learned]
            self.log.debug(
                f"resolve {host}: dropped the network's learned block page "
                f"answer(s) {', '.join(learned)}")
            if not ips:
                with self._lock:
                    self._blockpage_drops += 1
                self._stamp_negative(
                    host, qtype, now, 10,
                    "the network's DNS filter answered with its block page")
                raise ResolveError(
                    f"no addresses for {host} (the network is filtering this "
                    f"domain's DNS: every resolver this machine can reach "
                    f"answered with {', '.join(learned[:2])}, which is the "
                    "filter's block page, not the site)")
        # IMPOSSIBLE ANSWER GUARD (every source, including DoH): an
        # unspecified / multicast / broadcast / reserved address is poison
        # evidence whichever channel delivered it - the multicast trick
        # that makes every connect fail with no diagnostic, a bogus
        # broadcast record, or a reserved range nobody can reach. Placed
        # AFTER the sinkhole/block-page filters so those keep their own,
        # more precise diagnosis. Separate from the private-range guard
        # above (that one is plaintext-only and deliberately allows
        # loopback/RFC1918 for hosts-file and corporate split-DNS names).
        impossible = [ip for ip in ips if _is_impossible_ip(ip)]
        if impossible:
            ips = [ip for ip in ips if not _is_impossible_ip(ip)]
            with self._lock:
                self._spoof_drops += 1
                last_w = self._spoof_warned.get(host)
                self._spoof_warned[host] = now
            _ips_txt = ", ".join(impossible)
            _src_txt = source or "?"
            if last_w is None or now - last_w > 600:
                self.log.warn(
                    f"DNS answer for {host} from {_src_txt} points at "
                    f"{_ips_txt} (unspecified/multicast/reserved) - "
                    "dropped as a spoofed answer.")
            self.log.debug(
                f"resolve {host}: dropped impossible answer(s) "
                f"{_ips_txt} from {_src_txt}")
            if not ips:
                # SHORT TTL: a spoofed record is a network attack, not a
                # dead domain; the next lookup must re-ask, not inherit it.
                self._stamp_negative(
                    host, qtype, now, 10,
                    "DNS answered with an unusable (spoofed) address")
                raise ResolveError(
                    f"no addresses for {host} (the DNS answer was "
                    "unspecified/multicast/reserved - dropped as spoofed)")
        return ips

    def _lookup_uncached(self, host, qtype, now):
        """Full resolver chain (DoH → TCP → UDP → system) with caching.
        Called at most once per host at a time (in-flight coalescing)."""
        ips = []
        ttl = 120
        stale_served = False     # the answer below came from the stale cache
        verified_neg = None    # trusted negative verdict string (NXDOMAIN / NODATA)
        doh_note = None        # detailed last DoH verdict (helps messaging)
        source = None          # where the winning answer came from (logging)
        poison_kind = None     # last filter/poison value a plaintext leg gave
        # the per-domain bypass: a host on the force-ignore list skips the
        # DoH attempt entirely (primary AND cross-type below) and goes
        # straight to the plaintext chain
        with self._lock:
            bp = self._doh_bypass.get(host)
            if bp and bp[0] <= now:
                self._doh_bypass.pop(host, None)   # expired — ask DoH again
                bp = None
        bypass_doh = bp is not None
        # per-query CONSENSUS EVIDENCE (reset every lookup): which public
        # servers refused the name / which plaintext server answered - the
        # caller needs it to decide whether a negative may be cached
        self._last_nx_servers = []
        self._last_udp_source = None
        try:
            if self.cfg.doh_enabled and not bypass_doh:
                ips, ttl, doh_note = self._via_doh(host, qtype)
                if ips:
                    source = "doh"
                    self._note_doh_healthy()
            elif not self.cfg.doh_enabled:
                ips, ttl, doh_note = [], 120, None
            if not ips:
                # A DoH NODATA verdict is authoritative for public hosts —
                # skip plaintext fallbacks (saves 10s+ on dead/empty domains).
                # Private/split-horizon hosts fall through to TCP/system.
                if (verified_neg is None and doh_note
                        and "NODATA" in doh_note
                        and "verified via DoH" in doh_note
                        and _public_hostname(
                            host, getattr(self.cfg, "excluded", ()) or ())):
                    verified_neg = doh_note
                # a single unconfirmed DoH NXDOMAIN vote makes TCP DNS the
                # second opinion (one agreeing server confirms it); with no
                # DoH vote, two TCP servers must agree
                # STALE BEFORE *ANY* PLAINTEXT: TCP DNS is plaintext too.
                # DoH produced NO verdict (outage), and a recently-expired
                # TLS-authenticated answer exists: serve THAT rather than
                # letting a forged port-53 NXDOMAIN/answer preempt it.
                if (not ips and verified_neg is None and self.cfg.doh_enabled
                        and doh_note is None and not bypass_doh):
                    stale_now = self._serve_stale(host, qtype, now)
                    if stale_now:
                        ips, ttl, source, stale_served = (stale_now, 30,
                                                         "stale", True)
                        self.log.warn(
                            f"DoH unreachable — serving the STALE cached "
                            f"answer for {host} (ttl 30s) instead of "
                            "plaintext DNS, which this network could forge")
                if verified_neg is None and not ips:
                    try:
                        ips, ttl = self._via_tcp_dns(
                            host, qtype,
                            doh_nx_vote=bool(doh_note
                                             and doh_note.startswith(
                                                 "NXDOMAIN (unconfirmed")))
                    except VerifiedNegative as exc:
                        # Even a confirmed plaintext NX can be a school/
                        # work blocklist (all port-53 servers intercepted).
                        # If a recent AUTHENTICATED positive exists, serve
                        # it briefly instead of refusing a working site.
                        stale_now = self._serve_stale(host, qtype, now)
                        if stale_now:
                            ips, ttl = stale_now, 30
                            source, stale_served = "stale", True
                            verified_neg = None
                            self.log.warn(
                                f"{host}: serving the last secure DNS answer "
                                f"for 30 s instead of an NXDOMAIN from the "
                                f"network DNS ({exc}).")
                        else:
                            raise       # a confirming vote, no stale rescue
                    except (ResolveError, OSError):
                        ips, ttl = [], ttl
                    if ips:
                        ips, _pk = self._plain_usable(host, ips)
                        poison_kind = poison_kind or _pk
                    if ips:
                        source = "tcp"
                    else:
                        self.log.debug(
                            f"{host}: TCP DNS fallback produced no usable "
                            f"answer ({qtype})")
        except VerifiedNegative as exc:
            verified_neg = str(exc)
            ips, ttl = [], ttl
        if not ips and verified_neg is None:
            ips, ttl = self._via_udp_dns(host, qtype)
            if ips:
                ips, _pk = self._plain_usable(host, ips)
                poison_kind = poison_kind or _pk
            if ips:
                source = self._udp_source_label()
            else:
                self.log.debug(
                    f"{host}: UDP DNS fallback produced no usable "
                    f"answer ({qtype})")
        if not ips and verified_neg is None:
            # SECURE-DNS REFUSAL vs PLAINTEXT RESCUE: when the NETWORK's
            # own resolver is what answered DoH (system DNS), asking the
            # system resolver again is the same authority - keep it.
            # Otherwise a PUBLIC name that secure DNS refused (NXDOMAIN,
            # NODATA or a filtered answer) must NOT be re-asked through
            # the ISP's plaintext resolver: on a blocklisting network that
            # is precisely the injected answer, and it would silently
            # defeat the secure-DNS verdict. LAN-plausible names keep the
            # split-horizon path below.
            _doh_from_system = bool(
                doh_note and "system" in str(doh_note).lower())
            _may_ask_system = (_doh_from_system
                               or not self.cfg.doh_enabled
                               or not _public_hostname(
                                   host, getattr(self.cfg, "excluded", ()) or ()))
            if _may_ask_system:
                ips, ttl = self._via_system(host, qtype)
                if ips:
                    ips, _pk = self._plain_usable(host, ips)
                    poison_kind = poison_kind or _pk
            else:
                self.log.debug(
                    f"{host}: secure DNS refused the name ({doh_note}) - "
                    "the plaintext system resolver is NOT asked; its "
                    "answer is what a filtering network injects")
            if ips:
                source = "system"
            else:
                self.log.debug(
                    f"{host}: system DNS fallback produced no usable "
                    f"answer ({qtype})")
        if not ips and verified_neg and \
                not _public_hostname(host, getattr(self.cfg, "excluded", ()) or ()):
            # SPLIT-HORIZON LAST CHANCE — LAN-PLAUSIBLE NAMES ONLY: the
            # public resolvers (DoH + TCP second opinion) agree the name
            # does not exist, but the network's OWN resolver may still
            # know it (company/campus DNS). The chain used to declare the
            # domain dead without ever asking the local authority, and
            # the negative cache then locked the site out for the full
            # ttl. The system resolver is the local network's word: an
            # answer here wins, and secure DNS is force-ignored for this
            # domain (public DoH will keep saying NXDOMAIN for a name it
            # cannot know).
            # GATED on _public_hostname being FALSE: a single-label or
            # private-suffix name is exactly the split-horizon case. A
            # PUBLIC-looking name (a typo, or one two filtering DoH
            # resolvers deliberately refused) must NOT leak to the ISP's
            # plaintext resolver — that would both defeat the secure-DNS
            # refusal and make the dashboard's 'Blocked' count lie.
            sys_ips, sys_ttl = [], 120
            try:
                sys_ips, sys_ttl = self._via_system(host, qtype)
                if sys_ips:
                    sys_ips, _pk = self._plain_usable(host, sys_ips)
                    poison_kind = poison_kind or _pk
            except (ResolveError, OSError):
                pass
            if sys_ips:
                ips, ttl = sys_ips, sys_ttl
                source = "system"
                verified_neg = None
                with self._lock:
                    self._neg_cache.pop((host, qtype), None)
                try:
                    self.log.warn(
                        f"Secure DNS says {host} does not exist, but the "
                        f"local system resolver returned "
                        f"{sys_ips[0]} — accepting it as a split-horizon/"
                        "LAN answer. If this is a public site, the "
                        "network DNS may be tampered with.")
                except Exception:
                    pass
                self._force_ignore_doh(
                    host, "secure DNS said NXDOMAIN, the system resolver "
                    "answered")
        if not ips:
            # A resolver that ANSWERED (rcode 0) but has no usable records
            # is a trusted verdict (NODATA). A single unconfirmed DoH
            # NXDOMAIN vote is NOT — cache it briefly (60 s), not like a
            # confirmed negative (300 s).
            unconfirmed_nx = bool(verified_neg is None and doh_note
                                  and doh_note.startswith("NXDOMAIN (unconfirmed"))
            if (verified_neg is None and doh_note
                    and not ("NODATA" in doh_note
                             and "single resolver" in doh_note)):
                # a lone NODATA is not a verdict (see _via_doh): it must
                # not become a 300 s negative that hides a working site.
                # A lone NXDOMAIN keeps its own 60 s unconfirmed path.
                verified_neg = doh_note
            if verified_neg:
                # store the reason WITHOUT the host (the cached-raise adds it)
                reason = (verified_neg.split(": ", 1)[1]
                          if verified_neg.startswith(host + ": ") else verified_neg)
            else:
                reason = no_addresses_reason()
            if poison_kind and (verified_neg is None
                                or str(verified_neg).lower()
                                .startswith("error")):
                # KEEP THE HONEST DIAGNOSIS: every transport that spoke
                # answered with a filter value. Only the message was lost
                # when the drop moved per-leg; naming the real blocker
                # (sinkhole / block page / spoofed record) is what tells
                # the user the network is filtering, not the domain. An
                # "error: all failed" note is NOT a domain verdict, so the
                # poison reason wins over it.
                reason = {
                    "sinkhole": "all resolvers returned a sinkhole",
                    "blockpage": ("the network's DNS filter answered with "
                                  "its block page"),
                    "impossible": ("DNS answered with an unusable "
                                   "(spoofed) address"),
                }[poison_kind]
            neg_ttl = 60 if unconfirmed_nx else (300 if verified_neg else 120)
            # THE ISP BLOCKING THE DESTINATION IP ITSELF IS INVISIBLE HERE:
            # 'no addresses for' has a hundred possible causes, and most of
            # them are NOT the site's fault (resolver outages, filtered
            # port 53, a tampering middlebox). A reachable hostname is
            # worth remembering for a while: SECONDS would be right for
            # the domain, and wrong for the user (every retry re-paid the
            # whole DoH -> TCP -> UDP -> system chain).
            # A TOTAL DNS OUTAGE IS NOT A DEAD-DOMAIN VERDICT: no resolver
            # ever ANSWERED (no DoH note, no verified negative) — the
            # network itself was down. The old 120-s negative made every
            # host attempted during a flap keep refusing to connect
            # minutes after the network was back (Teams trouter, roblox
            # APIs, discord gateway all showed the '(cached)' refusals in
            # the wild): resolve() raised the cached negative without even
            # retrying, and every retry DURING the outage re-armed the
            # 120 s. An outage gets a few seconds only — the very next
            # attempt re-probes and succeeds the moment the network is
            # back. Real verdicts (NXDOMAIN / NODATA / refused / sinkhole)
            # keep their long ttls.
            if verified_neg is None and doh_note is None:
                neg_ttl = 5
            # A TOTAL OUTAGE IS A VERDICT ABOUT THE NETWORK, NOT THE DOMAIN:
            # say so in the WARN the user reads (80 near-identical
            # "dead domain" lines for hosts that resolve fine every other
            # day is a bug report in itself).
            try:
                _down = bool(verified_neg is None and doh_note is None
                             and self._network_down())
            except Exception:      # noqa: BLE001 - wording only
                _down = False
            if _down:
                reason = no_addresses_reason(known=True)
            # TAMPER-EVIDENT NEGATIVES: an NXDOMAIN for a host that had a
            # WORKING TLS-authenticated answer within the last hour is
            # suspicious — domains rarely go from resolving to nonexistent
            # in an afternoon, but a tampering network can produce a
            # verified-looking NXDOMAIN instantly (a middlebox with a
            # machine-installed CA can MITM DoH itself). Such a refusal
            # gets a SHORT ttl (self-heals in 60 s instead of 300) and a
            # one-time honest WARN; a genuine domain takedown just
            # re-raises the same warning shape and heals the same way.
            stale_rescue = None
            _neg_is_nx = bool(verified_neg and "NXDOMAIN" in verified_neg)
            if (verified_neg and self.cfg.doh_enabled
                    and not str(verified_neg).lower().startswith("error")):
                with self._lock:
                    prev = self._cache.get((host, qtype))
                # ONLY A SAME-FAMILY CACHED ANSWER IS CONTRADICTED. A
                # cross-type fill (the IPv4 A answer cached under the
                # AAAA key) never answered THIS type, so an AAAA NODATA
                # against it is the expected reply, not tampering.
                if (prev and now - prev[0] <= 3600
                        and _answers_match_qtype(prev[1], qtype)):
                    neg_ttl = 60
                    # TAMPER-RESISTANT STALE RESCUE: a NXDOMAIN that
                    # contradicts a recently authenticated positive is
                    # exactly what a DNS-tampering middlebox produces.
                    # Refusing for 60 s made every site fail while the
                    # proxy was running. Serve the last secure answer
                    # instead; TLS still authenticates the destination.
                    stale_rescue = self._serve_stale(host, qtype, now)
                    with self._lock:
                        last = self._nx_flip_warned.get(host)
                    if last is None or now - last > 600:
                        with self._lock:
                            self._nx_flip_warned[host] = now
                            self._tamper_events += 1
                        _kind = ("NXDOMAIN" if _neg_is_nx
                                  else "an empty DNS answer")
                        self.log.warn(
                            f"Secure DNS suddenly returned {_kind} for "
                            f"{host}, but it resolved normally less than an "
                            "hour ago — this network may be tampering with "
                            "secure DNS (or the domain was just taken "
                            "down). "
                            + ("Serving the last secure answer for 30 s "
                               "instead of refusing." if stale_rescue else
                               "The refusal expires in 60 s and will be "
                               "retried."))
            if stale_rescue:
                ips, ttl, source, stale_served = (
                    stale_rescue, 30, "stale", True)
                verified_neg = None
                self.log.info(
                    f"{host}: serving the last secure DNS answer for 30 s "
                    "instead of a suspicious "
                    + ("NXDOMAIN." if _neg_is_nx else "empty answer."))
            if not ips:
                # EVIDENCE-GATED: a UDP/TCP timeout is not a verdict. A
                # DoH VOTE (even an unconfirmed single-resolver NXDOMAIN)
                # is authenticated evidence from a resolver we trust - but
                # it is cached SHORT (60 s), never for the long ttl.
                _vote = bool(verified_neg) and not str(
                    verified_neg).lower().startswith("error")
                if _vote:
                    # CONFIRMED (two sources agreed): the full 300 s
                    # verdict. UNCONFIRMED (one authenticated vote): 60 s.
                    _conf = "unconfirmed" not in str(verified_neg)
                    self._store_negative(
                        host, qtype, now + (neg_ttl if _conf else min(neg_ttl, 60)),
                        reason, drop_positive=_conf,
                        name_level="NXDOMAIN" in str(verified_neg))
                else:
                    # A MISS, NOT A VERDICT (see every guard above): the app
                    # gets its "no addresses for" immediately - the user
                    # sees 'refused', never a 3 s connect stall - and the
                    # MISS is remembered for a few seconds only. Caching it
                    # longer made a filtered network keep answering from a
                    # stale miss after its DNS recovered, and a retrying app
                    # paid a minute of instant refusals for a site that
                    # worked again two seconds later; not caching it at all
                    # ran the whole DoH -> TCP -> UDP -> system chain (up to
                    # ~10 s) on EVERY retry of an app that retries twice a
                    # second. Three seconds is the middle: one stall-free
                    # answer for a retry burst, then an honest re-probe.
                    self.log.debug(
                        f"{host}: DNS supplied no usable address (no "
                        "resolver ANSWERED, so this is not a verdict about "
                        "the name) - remembered for 3 s, then re-probed")
                    self._store_negative(
                        host, qtype, now + 3.0,
                        "DNS could not supply an address a moment ago "
                        "(no resolver's answer was usable)",
                        drop_positive=False)
                    self._note_miss((host, qtype), now)

            # CROSS-TYPE last chance: a name can be AAAA-only
            # (brunhild.challenges.cloudflare.com: the A query is a verified
            # NODATA from every provider, but AAAA has live addresses) or
            # A-only. This runs whether or not the first verdict was
            # verified — NXDOMAIN skips it (the name does not exist at all,
            # so no record type can answer). Finding a usable address here
            # beats reporting a false 'dead domain'.
            nx_verdict = bool(verified_neg and "NXDOMAIN" in verified_neg)
            if not nx_verdict and not stale_rescue:
                ips, ttl, source, verified_neg, reason, neg_ttl = \
                    self._cross_type_fallback(host, qtype, now, doh_note,
                                              bypass_doh, verified_neg,
                                              reason, neg_ttl)
            if not ips:
                if bypass_doh:
                    # the bypassed plaintext chain ALSO found nothing: the
                    # bypass entry may be stale (the domain changed) — drop
                    # it so the next lookup asks secure DNS again
                    with self._lock:
                        self._doh_bypass.pop(host, None)
                # SERVE-STALE (RFC 8767 flavored): every path failed, but if
                # a recently-expired DoH answer is still within the
                # staleness window, serve it briefly instead of refusing.
                # (The plaintext paths were ALREADY tried above without a
                # usable answer, and the stale-before-plaintext call above
                # handled the case where a stale answer should beat them.)
                stale = None
                if self.cfg.doh_enabled:
                    stale = self._serve_stale(host, qtype, now)
                if stale:
                    ips, ttl = stale, 30      # brief — resolver retries DoH soon
                    stale_served = True
                    self.log.warn(
                        f"DoH unreachable — serving the STALE cached answer "
                        f"for {host} (ttl {ttl}s); plaintext fallback skipped")
            if not ips:
                self.log.debug(
                    f"{host}: DNS fallback chain exhausted (qtype {qtype}, "
                    f"source={source!r}, doh={doh_note!r}, "
                    f"verified_negative={verified_neg!r})")
                raise ResolveError(reason if reason.startswith("no addresses for ")
                                   else f"no addresses for {host} ({reason})")

        # A WORKING ANSWER ends the 'just missed' memo: a stale or alternate
        # path can answer AFTER the miss was stamped, and the next lookup
        # must not be told the name is unanswerable.
        self._miss_seen.pop((host, qtype), None)
        ips = self._vet_answers(host, qtype, ips, source, doh_note,
                                verified_neg, now)
        self._miss_seen.pop((host, qtype), None)

        # the Secure-DNS degradation notice: warn once per 5 minutes when
        # DoH was enabled but a plaintext path produced the address (after
        # the sinkhole filter so a rejected answer never consumes the
        # throttle slot, and only for a genuinely usable answer). "stale"
        # is an authenticated DoH answer, not a plaintext one — excluded.
        # only a GENUINE DoH outage is a degradation: a per-domain
        # bypass (split horizon) and a DoH NODATA that plaintext DNS
        # answered are intentional/answers, not failures. The old check
        # flagged both as 'Secure DNS unreachable' and flipped the badge.
        doh_outage = (doh_note is None
                      or str(doh_note).lower().startswith("error"))
        _plain_kind = self._plain_source_kind(source)
        # INTERCEPTION MARK: a plaintext leg that answered with a filter's
        # block page proves port 53 is being rewritten on this network. The
        # split-horizon trust below (and _system_is_local_authority) reads
        # this so an intercepted network can never pass itself off as "the
        # LAN resolver" and earn a permanent secure-DNS bypass.
        if poison_kind in ("blockpage", "sinkhole"):
            self._network_intercepted = True
        if (_plain_kind is not None and ips
                and self.cfg.doh_enabled and not bypass_doh
                and doh_outage):
            self._plain_fallback_warn(host, source)

        # PER-DOMAIN BYPASS TRIGGER: secure DNS ANSWERED (an outage leaves
        # doh_note None) but had no usable record, while a plaintext path
        # produced the address — a split-DNS/parental-filter pattern where
        # every lookup would re-pay the full DoH round-trip. Force-ignore
        # secure DNS for this domain for a while.
        if (ips and not stale_served and _plain_kind is not None
                and self.cfg.doh_enabled and doh_note is not None
                and not _public_hostname(
                    host, getattr(self.cfg, "excluded", ()) or ())):
            # SPLIT-HORIZON / SECURE-DNS BYPASS GUARD: a public name must
            # not get a permanent per-domain DoH bypass from a forgeable
            # plaintext answer. (A LAN-looking name still needs its local
            # resolver; private suffixes keep the fast bypass.)
            # LOCAL AUTHORITY ONLY: the bypass must not be earned by a
            # PUBLIC anycast server refusing a public name - on a filtered
            # network that is exactly the injection, and it used to turn
            # secure DNS OFF for the domain for the whole bypass window.
            if not self._system_is_local_authority(source):
                self._force_ignore_doh(
                    host, f"secure DNS had no usable record ({doh_note}), "
                    "plaintext DNS answered")

        # None -> sensible default. `ttl or 120` used to conflate a legit
        # 0-TTL answer with 'no TTL' and cache it for 120 s — same fix as
        # the UDP/TCP fallback paths above. The 10 s floor keeps the
        # zero-TTL answer usable (a 10-s cache is harmless; the honest
        # 'do not cache' intent survives).
        ttl = min(300, max(10, int(ttl) if ttl is not None else 120))
        # PLAINTEXT FALLBACK CACHE IS SHORT: a TCP/UDP/system answer is
        # forgeable on path. Caching it for the full 300 s TTL kept a
        # poisoned address alive long after DoH recovered; a 60 s ceiling
        # lets the authenticated resolver correct it while still avoiding
        # a lookup storm during a real outage.
        # SECURITY-DOWNGRADE FLOOR: while secure DNS is ENABLED, an
        # answer that did not come from DoH can only be trusted for a
        # short while. The 60 s ceiling below still let a forged answer
        # survive a VPN reconnect; 30 s keeps the "cheap during an outage"
        # benefit and halves the poison window. ("stale" is an
        # authenticated DoH answer and is not affected.)
        if (self.cfg.doh_enabled and not stale_served
                and _plain_kind is not None):
            if ttl > self._PLAINTEXT_TTL_CAP:
                ttl = self._PLAINTEXT_TTL_CAP
        self._store_positive(host, qtype, now + ttl, ips,
                              fresh=not stale_served)
        self.log.debug(f"resolve {host} -> {', '.join(ips[:4])} (ttl {ttl}s)")
        return list(ips)

    def _plain_source_kind(self, source):
        """'tcp' | 'udp' | 'system' for a PLAINTEXT source label, else None.

        THE LABEL IS NOT THE KIND: a UDP answer is labelled 'udp:<server>'
        (who answered) so the split-horizon logic can tell a public anycast
        server from the local authority. Every `source in ('tcp','udp',
        'system')` membership test therefore MISSED UDP answers - no
        degradation warning, no degraded badge, and the forgeable answer
        was cached for the full 300 s instead of the 30 s plaintext cap.
        Normalise through here, never compare the raw label.
        """
        s = str(source or "")
        if s in ("tcp", "system"):
            return s
        if s == "udp" or s.startswith("udp:"):
            return "udp"
        return None

    def _udp_source_label(self):
        """'udp' normally, 'udp:<ip>' when the answer came from the
        NETWORK's own resolver (a DHCP/DNS-server address). The caller
        uses that to tell a forgeable-by-anyone answer from the answer of
        the authority the user already trusts for private names."""
        ip = getattr(self, "_last_udp_source", None)
        return f"udp:{ip}" if ip else "udp"

    def _stamp_negative(self, host, qtype, now, ttl, reason,
                        drop_positive=True, name_level=False,
                        allow_silence=False):
        """Cache a NEGATIVE answer only on EVIDENCE, never on silence.

        The old chain cached `no addresses` for 60-120 s from a UDP
        TIMEOUT: one dropped packet took a working site out for up to two
        minutes and the proxy then told the user the name does not exist.
        A negative is stamped only when
          - DoH was OFF (nothing to verify against), or
          - DoH produced a VERIFIED negative, or
          - two plaintext servers agreed (the NX consensus), or
          - the machine's own DNS server refused a LAN-looking name
            (split horizon: that IS the local authority).
        Otherwise nothing is cached and the next connection asks again.
        """
        cacheable = True
        if self.cfg.doh_enabled and not allow_silence:
            # a DoH-CONFIRMED negative is evidence on its own (the caller
            # only passes drop_positive=False for a vote it distrusts)
            cacheable = bool(drop_positive) or bool(
                getattr(self, "_last_nx_servers", None)
                or self._system_is_local_authority(
                    "system" if getattr(self, "_last_udp_source", None)
                    is None else f"udp:{self._last_udp_source}"))
        if not cacheable:
            self.log.debug(
                f"{host}: negative answer not cached (no second opinion; "
                "the next lookup re-asks instead of trusting a silence)")
            return
        self._store_negative(host, qtype, now + ttl, reason,
                             drop_positive=drop_positive,
                             name_level=name_level)

    # -- the machine's own DNS plumbing ----------------------------------
    # WINDOWS CAN ANSWER DNS *ITSELF*, OUTSIDE HOOKIP: a Name Resolution
    # Policy Table (NRPT) rule — the group policy a managed/filtered device
    # gets — sends chosen names to a server the policy names, and the
    # Windows DoH policy can have the OS resolver use a DoH server on its
    # own. Both apply to whatever queries through the OS resolver (not to
    # HookIP's own sockets), so a device "configured for the filter" can
    # answer around HookIP even while HookIP resolves securely.
    _ENV_TTL = 60.0
    _ENV_CACHE: dict = {}          # one shared 1-minute memo (see below)
    # THE MACHINE'S DNS SERVERS ARE A MACHINE-WIDE FACT, NOT A LIVE VALUE.
    # Reading them means enumerating every interface under
    # HKLM\...\Tcpip\Parameters\Interfaces and reading two values from
    # each - a BLOCKING registry walk on the UI thread, and the dashboard
    # badge asked for it on EVERY tick (twice a second while traffic
    # flows). It answers one question: "is this device configured with a
    # filtering resolver?" - the answer changes when the user changes
    # their DNS settings, not twice a second. A 30 s memo makes that
    # question cost one registry walk every 30 s instead of every tick.
    _FILTER_TTL = 30.0
    _FILTER_CACHE: dict = {}       # one shared 30-second memo

    @classmethod
    def _machine_filter_state(cls):
        """(filtering servers, product name) - detected at most every 30 s.

        The detection is a read-only registry walk (see _FILTER_TTL). It
        is memoised here, OUTSIDE the resolver lock, and the memo is
        shared by every resolver instance - they all ask the same
        machine-wide question.
        """
        now = time.monotonic()
        cached = cls._FILTER_CACHE.get("filter")
        if cached and now - cached[0] < cls._FILTER_TTL:
            return cached[1], cached[2]
        filter_dns = []
        product = ""
        try:
            machine_dns = machine_dns_servers()
            # ONE rule with App._filter_dns_env (the Start notice): the
            # wide is_filtering_range(), not is_filter_dns_server() (Cisco
            # only). The two readers used to disagree, so a NextDNS/ControlD
            # device was named by the notice and left blank on the badge.
            filter_dns = [s for s in machine_dns if is_filtering_range(s)]
            for s in filter_dns:
                product = product or filter_product_of(s)
        except Exception:      # noqa: BLE001 — detection is best-effort
            filter_dns = []
        cls._FILTER_CACHE["filter"] = (now, list(filter_dns), product)
        return list(filter_dns), product

    @staticmethod
    def _windows_dns_env():
        """(nrpt rules, system DoH hint) — read-only, cached for a minute.

        Everything here is HKLM/registry data, readable without admin and
        never modified. Returns ([], '') when nothing is configured, and
        ([], '') when the registry cannot be read (best effort only).

        A STATICMETHOD with its OWN memo: the app (a plain object, not the
        resolver) asks the same question, and a bound method read
        `self._ENV_TTL` off that foreign object - raising, so the honest
        "best effort" fallback silently reported "no filter" for a device
        that had one.
        """
        now = time.monotonic()
        cached = Resolver._ENV_CACHE.get("env")
        if cached and now - cached[0] < Resolver._ENV_TTL:
            return cached[1], cached[2]
        rules: list = []
        doh = ""
        try:
            import winreg
            key = (r"SOFTWARE\Policies\Microsoft\Windows NT\DnsPolicyConfig")
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as root:
                    i = 0
                    while i < 32:
                        try:
                            sub = winreg.EnumKey(root, i)
                        except OSError:
                            break
                        i += 1
                        with winreg.OpenKey(root, sub) as k:
                            vals = {}
                            j = 0
                            while j < 16:
                                try:
                                    name, val, _t = winreg.EnumValue(k, j)
                                except OSError:
                                    break
                                j += 1
                                vals[name] = val
                        names = vals.get("Name") or vals.get("GenericDNSServers")
                        servers = vals.get("GenericDNSServers") or ""
                        if isinstance(servers, (list, tuple)):
                            servers = ", ".join(str(x) for x in servers)
                        rules.append(f"{str(names or '(no namespace)')[:48]}"
                                     f" -> {str(servers)[:48] or 'policy'}")
            except FileNotFoundError:
                pass
            for path, vname in (
                    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                     "DohPolicy"),
                    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                     "DoHPolicy"),
                    (r"SYSTEM\CurrentControlSet\Services\Dnscache"
                     r"\Parameters", "DohPolicy")):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                        val, _t = winreg.QueryValueEx(k, vname)
                except OSError:
                    continue
                if val:
                    doh = f"{vname} at {path.rsplit(chr(92), 1)[-1]}"
                    break
        except OSError:
            rules, doh = [], ""
        Resolver._ENV_CACHE["env"] = (now, rules, doh)
        return rules, doh

    def _system_is_local_authority(self, source):
        """True when the winning plaintext answer came from this
        machine/network's OWN resolver rather than a public one.

        A split-horizon corporate name (intranet.corp) has no public
        record: DoH answers NODATA, and the LAN resolver is the only
        authority. That is a legitimate per-domain bypass. The SAME
        pattern over a PUBLIC anycast server (1.1.1.1, 8.8.8.8) is what
        an on-path filter produces: it intercepts port 53, refuses the
        name through the public server's IP, and the "plaintext answered"
        rule then disabled secure DNS for that domain - a silent bypass.
        """
        src = str(source or "")
        if src != "system" and not src.startswith("udp:"):
            return False
        # INTERCEPTED OR CONFIGURED? A "local" authority is TRUSTED to win
        # over secure DNS (split horizon). That trust must not be forgeable:
        # a network that refuses every public resolver and hijacks port 53
        # towards its own filter also looks like "the LAN resolver answered",
        # and the old rule then turned secure DNS OFF for the domain for the
        # whole bypass window - exactly what a managed device would want.
        # Evidence that port 53 is interfered with (a learned/pinning block
        # page, an OS refusal) or a filter product's own resolver address
        # (NextDNS, ControlD) means "intercepted", not "local authority".
        try:
            if getattr(self, "_network_intercepted", False) \
                    or self._dns_port_blocked():
                return False
        except Exception:      # noqa: BLE001 - trust gate must not raise
            pass
        ip = src.split(":", 1)[1] if ":" in src else ""
        if ip and _is_filtering_resolver(ip):
            # A COMMERCIAL FILTER'S OWN ADDRESS: NextDNS (45.90.28.0/24) and
            # ControlD's FILTERING range are internet resolvers, NOT a LAN
            # authority - "the network published its own resolver" is not
            # the split-horizon case and must not earn a permanent bypass.
            #
            # CONTROLD HAS TWO FACES. HookIP ships freedns.controld.com
            # (76.76.2.0/24 and 76.76.10.0/24) as a TRUSTED DoH resolver,
            # while its filtering service lives in 76.76.3.0/24 and
            # 76.76.11.0/24. Refusing every 76.76.2.0/24 address meant that
            # a name answered by the resolver HookIP itself trusts could
            # never be treated as the network's own authority, and the same
            # range was simultaneously reported as "the filter owns this
            # device". Only the filtering ranges are refused now.
            return False
        if ip and ip not in UDP_DNS_LAST_RESORT \
                and ip not in TCP_DNS_FALLBACKS:
            return True         # the network's own server answered
        # A PUBLIC ANYCAST SERVER IS NEVER THE LOCAL AUTHORITY. 1.1.1.1 /
        # 8.8.8.8 (the last-resort lists above) are public servers; the
        # answer came from THEM, not from the machine's split-DNS resolver.
        # This used to fall through to _dns_server_is_local(), which only
        # looked right while that helper was silently broken (always
        # False). Once the helper parsed FIXED_INFO correctly, a 1.1.1.1
        # answer on a machine whose own resolver is loopback (VPN/WARP DNS
        # proxy) was wrongly trusted as a local authority - and a bare
        # silence got cached as a negative.
        if ip:
            return False
        # A PINNED NAME IS NOT A LAN NAME: the OS answers a hosts-file (or
        # MDM/AV block-listing) entry before any DNS server - admin-owned,
        # so HookIP cannot even read it, but a HOST-LOCAL pin is not a
        # network-wide split horizon: the answer agrees with secure DNS
        # elsewhere, so it must not earn the trust that switches secure DNS
        # off here (the app reports such an override instead). A recorded
        # system answer for a public name is enough to withhold the trust;
        # nothing is ever refused because of it.
        try:
            if getattr(self, "_pinned_ips", None):
                return False
        except Exception:      # noqa: BLE001 - trust gate must not raise
            return False
        return self._dns_server_is_local()

    # ONE REUSED 64 KiB PARAMS BUFFER. This probe used to allocate a fresh
    # 64 KiB ctypes buffer on every call - the largest single allocation in
    # the resolver's steady state, and it runs each time the split-DNS
    # trust gate is answered. The contents are copied out immediately, so
    # the buffer is borrowed, never shared.
    _NETPARAMS_BUF = None

    def _netparams_buf(self):
        if Resolver._NETPARAMS_BUF is None:
            import ctypes as _c
            Resolver._NETPARAMS_BUF = _c.create_string_buffer(65536)
        return Resolver._NETPARAMS_BUF

    def _dns_server_is_local(self):
        """Is the system DNS server a LAN/loopback address (split DNS)?

        Walks FIXED_INFO.DnsServerList through the shared struct walker
        (reusing _netparams_buf) and adds the IPv4+IPv6 DNS servers of UP
        adapters from GetAdaptersAddresses: FIXED_INFO is IPv4-only, so an
        IPv6-only router/DHCPv6 local resolver (fd00::1, fe80::1, ::1) was
        invisible and a split-horizon network was misread as public DNS.
        The old version decoded the buffer as TEXT: `buf.value` stops at
        the first NUL (the 132-byte HostName), so it answered False on
        EVERY machine."""
        ips = []
        try:
            import ctypes
            from ctypes import wintypes as wt
            _IP_ADDR_STRING, _FIXED_INFO = _fixed_info_types()
            iphlp = ctypes.windll.iphlpapi
            size = wt.ULONG(65536)
            buf = self._netparams_buf()
            if iphlp.GetNetworkParams(buf, ctypes.byref(size)) == 0:
                ips.extend(_fixed_info_dns_ips(buf))
        except Exception:      # noqa: BLE001 - diagnostics only
            pass
        try:
            ips.extend(_adapter_dns_ips())
        except Exception:      # noqa: BLE001 - diagnostics only
            pass
        for txt in ips:
            try:
                addr = ipaddress.ip_address(txt)
            except ValueError:
                continue
            if addr.is_loopback or addr.is_private or addr.is_link_local:
                return True
            if isinstance(addr, ipaddress.IPv6Address):
                mapped = addr.ipv4_mapped
                if mapped is not None and (mapped.is_loopback or
                                           mapped.is_private or
                                           mapped.is_link_local):
                    return True
        return False

    def _force_ignore_doh(self, host, reason):
        """Force-ignore secure DNS for ONE domain: for _BYPASS_TTL every
        lookup of this host skips the DoH attempt (primary and cross-type)
        and goes straight to the plaintext chain. Auto-expires, so DoH is
        periodically re-asked — if it then answers, the entry is simply
        not refreshed and normal resolution resumes."""
        with self._lock:
            if len(self._doh_bypass) > self._BYPASS_CAP:
                now2 = time.time()
                alive = {h: e for h, e in self._doh_bypass.items()
                         if e[0] > now2}
                if len(alive) > self._BYPASS_CAP:
                    alive = dict(sorted(alive.items(),
                                        key=lambda kv: kv[1][0],
                                        reverse=True)
                                 [:self._BYPASS_CAP // 2])
                self._doh_bypass = alive
            self._doh_bypass[host] = (time.time() + self._BYPASS_TTL,
                                      str(reason)[:160])
        self.log.info(f"secure DNS force-ignored for {host} for "
                      f"{self._BYPASS_TTL // 60} min ({reason})")

    def doh_bypass_snapshot(self):
        """Currently force-ignored domains as [(host, reason)], for the
        diagnostics report."""
        now = time.time()
        with self._lock:
            return sorted(
                ((h, r) for h, (exp, r) in self._doh_bypass.items()
                 if exp > now),
                key=lambda kv: kv[0])

    # -- strategies ------------------------------------------------------
    # -- circuit breaker -------------------------------------------------
    # A resolver that fails repeatedly (blocked IPs, dead network path)
    # used to be retried on EVERY lookup — each miss burned a hedge slot
    # and 0.4 s of latency for the other resolvers. After 3 consecutive
    # failures it now cools down for 5 minutes and is skipped by the
    # rotation (unless ALL resolvers are cooling, in which case nobody is
    # skipped — a total outage must still be attempted). The first
    # success resets it.
    # TOTAL budget for ONE resolve's DoH phase (all resolvers,
    # hedged): the per-attempt timeouts multiply out to ~17 s on a
    # DoH-blocked network — this bounds the phase so plaintext
    # fallbacks start in seconds, and the per-domain bypass keeps
    # the next lookups fast.
    _VIA_DOH_BUDGET = 8.0
    # Bounded OS-resolver wait: getaddrinfo has NO timeout parameter and
    # Windows can keep it blocked for minutes on a blackholed network (a
    # wild session's api.spotify.com lookup spent 251.8 s in the resolver
    # chain — the app had long given up and the handler thread was
    # still waiting). Run it in a daemon thread and stop waiting after
    # this long: the lookup finishes harmlessly in the background, and
    # the caller either uses a faster resolver's answer or fails while
    # the app can still retry.
    _SYSTEM_DNS_TIMEOUT = 6.0
    # a plaintext (forgeable) answer may be cached this long while
    # secure DNS is enabled
    _PLAINTEXT_TTL_CAP = 30
    _CB_FAILS = 3 # consecutive failures before the cooldown
    _CB_COOLDOWN = 300.0   # seconds

    def _stamp_net_down(self, exc):
        """Mark a WHOLE-NETWORK outage (WinError 10051/10065).

        ONLY the DoH candidate path used to stamp this, but on a real
        outage the PLAINTEXT DNS attempts fail FIRST (the log shows
        "TCP DNS 8.8.4.4/9.9.9.9/149.112.112.112 failed: 10051" and
        only then a DoH demotion) - so every resolver still got demoted
        for 5 minutes during the very outage the marker exists to
        absorb. Stamping here too closes that ordering hole.
        """
        try:
            if any(w in str(exc) for w in ("10051", "10065")):
                self._net_down_until = time.time() + 30.0
                self._net_down_seen = time.time()
                return
            # A LOCAL FIREWALL SAYS NO INSTEAD OF A ROUTE DYING: WinError
            # 10013 (WSAEACCES) is the same situation from HookIP's point of
            # view - nothing this machine can reach right now - but it used
            # to fall through and every DoH resolver was demoted for 5
            # minutes for a block that has nothing to do with them. Treat
            # it as the outage it is, and remember why (see
            # _note_os_blocked) so the log stops blaming the network.
            from .proxy import _os_refused
            if _os_refused(exc):
                self._net_down_until = time.time() + 30.0
                self._net_down_seen = time.time()
        except Exception:      # noqa: BLE001 - detection only
            pass

    # A FIREWALL SAYS NO LOCALLY, SO NEVER PAY FOR IT TWICE: WinError 10013
    # is the OS refusing the socket (a policy/firewall rule, not a dead
    # route), and the user's NextDNS-run log carried FORTY-EIGHT identical
    # "TCP DNS <ip> failed: 10013" lines within two seconds - every host
    # lookup re-dialled eight servers the OS was never going to let out.
    # The refusal is remembered for the session; one line says it once.
    _PORT_BLOCKED_TTL = 1800.0
    _PORT_BLOCKED_RETRY_AFTER = 120.0   # quieter probes, in case a policy
                                        # was lifted (a new network is a
                                        # different matter: see below)

    def _note_os_blocked(self, exc, where):
        """One WARN per session: the OS is refusing EVERY outbound socket.

        A restrictive third-party firewall (MiniWall-style 'block
        everything') produced a log of nothing but 10013 lines - at DEBUG,
        so the visible log looked like a network outage with HookIP at
        fault. The evidence is that the refusal hits DNS (53), DoH (443)
        and the direct probe alike, which no remote server can cause.
        """
        try:
            from .proxy import _os_refused
            if not _os_refused(exc):
                return
        except Exception:      # noqa: BLE001 - classification only
            return
        with self._lock:
            if getattr(self, "_os_block_warned", False):
                return
            self._os_block_warned = True
        self.log.warn(
            f"Windows is refusing HookIP's outbound connections ({where}: "
            "access denied, WinError 10013) - a local firewall or security "
            "policy is blocking this app, not the network. HookIP cannot "
            "resolve or reach anything until HookIP.exe is allowed in that "
            "product's app rules (or it is set to 'ask' rather than "
            "'block'). Plain DNS (53), DNS-over-HTTPS (443) and the direct "
            "probe all being refused at once is what identifies a local "
            "block rather than a dead network.")

    def _note_dns_port_blocked(self, exc):
        """Remember an OS-level refusal of the plaintext DNS fallbacks."""
        try:
            if getattr(exc, "winerror", None) != 10013:
                return
        except Exception:      # noqa: BLE001 - not a Windows socket error
            return
        now = time.monotonic()
        # THE INSTANCE LOCK, NOT A GUESSED ONE. This read
        # getattr(self, "_port_block_lock", None) or _LEARNED_LOCK, and
        # `_port_block_lock` is written NOWHERE, so the guard protected the
        # _dns_port_blocked_* fields below with the MODULE-wide learned-DNS
        # lock - a different mutex that other threads hold for long network
        # work, which turned a one-line flag update into a stall behind it.
        with self._lock:
            if getattr(self, "_dns_port_blocked_at", None) is not None:
                return
            self._dns_port_blocked_at = now
            self._dns_port_blocked_until = now + self._PORT_BLOCKED_TTL
            self._dns_port_probe_at = now + self._PORT_BLOCKED_RETRY_AFTER
        self.log.warn(
            "Windows refused every plaintext DNS fallback (port 53: "
            "'access denied', WinError 10013) - a local firewall/policy "
            "blocks that port for HookIP, so lookups continue over "
            "DNS-over-HTTPS (443) only. This is not a HookIP error; see "
            "Windows Security > Firewall > Allow an app through firewall.")

    def _dns_port_blocked(self):
        """True while the OS refusal of port 53 is still in force."""
        until = getattr(self, "_dns_port_blocked_until", 0.0)
        if not until or time.monotonic() >= until:
            return False
        return time.monotonic() < getattr(self, "_dns_port_probe_at",
                                          float("inf"))

    def filtered_reason(self, host):
        """A one-line 'this network is filtering it' verdict, or ''.

        Read by the proxy when a stored address stops answering, so the
        log can name the blocker instead of a bare timeout."""
        try:
            with self._lock:
                neg = self._neg_cache.get((host, dnsmsg.TYPE_A))
            if neg and neg[0] > time.time() and "filter" in str(neg[1]):
                # A NETWORK verdict, said in one honest phrase
                return ("this network is filtering the name: every resolver "
                        "this machine can reach answered with the filter's "
                        "block page, not the site")
        except Exception:      # noqa: BLE001 - decoration only
            pass
        if self._dns_port_blocked():
            return ("the network drops plaintext DNS here (port 53 refused) "
                    "and this name only resolved through it")
        return ""

    def _tcp_dns_servers(self):
        """The plaintext TCP servers worth dialling right now."""
        if not self._dns_port_blocked():
            return TCP_DNS_FALLBACKS
        self._dns_port_probe_at = (time.monotonic()
                                   + self._PORT_BLOCKED_RETRY_AFTER)
        return []

    def _udp_dns_servers(self):
        """The plaintext UDP servers worth dialling right now."""
        if not self._dns_port_blocked():
            return UDP_DNS_LAST_RESORT
        return []

    # how much of the second opinion one probe may spend, and how often
    # it is retried while a method is still hanging in the balance
    _TRUST_PROBE_BUDGET = 4.0
    _TRUST_RETRY_S = 300.0

    def _trust_console(self, trust):
        """Act on a probe verdict (see DnsMethodTrust).

        Enforces the proven one (a refused method stays refused, a proven
        rewrite outranks a remembered bypass), and - while this session is
        still whole - RUNS the probe whenever it is cheap: inside a
        request that has already waited uselessly on its own resolvers,
        never on its critical path. Everything is rate limited."""
        if trust is None:
            return False
        verdicts = dict(getattr(trust, "_verdicts", {}) or {})
        if not verdicts:
            return False
        by = getattr(trust, "_truth_from", "")
        verdicts["_by"] = by
        verdicts["_at"] = time.monotonic()
        self._trust_verdicts = verdicts
        # STRIKES, not distinct keys: two disagreeing answers about the
        # SAME question are what proves the wire wrong (see _bad)
        self._plain_wrong = max([
            n for k, n in (trust._strikes or {}).items()
            if (k == "plain" or k.startswith("plain:"))
            and trust._evidence.get(k) == "refuted"] or [0])
        self._method_refusal()
        return True

    def _trust_may_be_wrong(self):
        """Cheap, non-blocking: may a probe run in this request?"""
        if getattr(self, "_trust_watch_busy", False):
            return False
        at = float(getattr(self, "_trust_watch_at", 0.0) or 0.0)
        return (time.monotonic() - at) >= self._TRUST_RETRY_S

    def _trust_watch_async(self, chunk, upstream):
        """Prove the network in the background (a worker, never a request)."""
        if not self._trust_may_be_wrong():
            return
        self._trust_watch_at = time.monotonic()
        self._trust_watch_busy = True

        def work():
            try:
                t = trust_of_network(self.log if hasattr(self, "log") else None,
                                     chunk=chunk, upstream=upstream,
                                     budget=self._TRUST_PROBE_BUDGET)
                self._trust_console(t)
            except Exception as exc:   # noqa: BLE001 - a probe never breaks
                self.log.debug(f"DNS trust probe failed: {exc}")
            finally:
                self._trust_watch_busy = False

        try:
            threading.Thread(target=work, name="hookip-dns-trust",
                             daemon=True).start()
        except RuntimeError:
            self._trust_watch_busy = False

    def _pos_probe_get(self, servers=None):
        """The self-name probe memo (server -> result), or None.

        A memo measured on ANOTHER network says nothing about this one, so
        it is dropped (the caller then schedules a fresh probe) instead of
        reporting a stale label. "Another network" is decided by the
        PUBLIC servers the memo was measured for: a memo that covers NONE
        of them (an empty one, or one measured for a resolver the user has
        since moved off) answers nothing about this network."""
        memo = self._pos_probe
        if not isinstance(memo, dict):
            return None
        if memo and servers is not None:
            try:
                want = frozenset(str(s) for s in servers
                                 if ":" not in str(s)
                                 and _ip_kind(s) == "public")
            except Exception:      # noqa: BLE001 - a label, never a blocker
                want = frozenset()
            if not want:
                return None        # no public resolver to read the memo for
            # An UNRECORDED scope (no probe this session, a test double, an
            # object restored from a snapshot) says nothing about where the
            # memo came from, so the memo's own content is the scope.
            covered = getattr(self, "_pos_probe_for", frozenset()) or \
                frozenset(memo)
            if not (covered & want):
                return None
        return dict(memo)

    def _pos_probe_async(self, servers):
        """Measure (in the background) whether a resolver hijacks DNS.

        One plaintext PTR per PUBLIC IPv4 resolver, at most 8 s in total;
        the result is a memo this object exposes to the dashboard. Never
        runs twice at once and never raises - a probe is a label, not a
        dependency.

        THE BUSY FLAG IS SET BEFORE ANY BRANCH. It used to be set after
        the "nothing to ask" return, and to assume it started False: an
        object built without __init__ (a test double, or a snapshot of a
        resolver whose state was never initialised) raised AttributeError
        on the READ, which secure_dns_status's blanket `except` swallowed
        - so the tick quietly fell back to an INLINE probe on every dash
        frame, the exact stall it documents it must never pay. Every
        branch now leaves the flag written and consistent."""
        self._pos_probe_busy = True
        try:
            targets = [str(s) for s in (servers or [])
                       if _ip_kind(s) == "public" and ":" not in str(s)][:2]
        except Exception:          # noqa: BLE001 - a label, never a blocker
            targets = []
        covered = getattr(self, "_pos_probe_for", frozenset())
        if targets and self._pos_probe is not None \
                and covered == frozenset(targets):
            # ALREADY MEASURED FOR THIS VERY SET.
            # Each tick asks, so this is the normal path - and it must not
            # start a worker per frame. A network with NOTHING to ask is
            # handled below (it still has to record its empty memo).
            self._pos_probe_busy = False
            return
        self._pos_probe_for = frozenset(targets)
        if not targets:
            # nothing to ask: a local resolver's PTR is its owner's choice
            self._pos_probe = {}
            self._pos_probe_busy = False
            return

        def work():
            got = {}
            try:
                for s in targets:
                    got[s] = self_name_probe(s)
            except Exception as exc:      # noqa: BLE001 - never breaks
                try:
                    self.log.debug(f"DNS self-name probe failed: {exc}")
                except Exception:         # noqa: BLE001
                    pass
            finally:
                self._pos_probe = got
                self._pos_probe_busy = False

        try:
            threading.Thread(target=work, name="hookip-dns-position",
                             daemon=True).start()
        except RuntimeError:
            self._pos_probe_busy = False

    def _learn_blockpage(self, host, ips, answers=None):
        """Name the block page this network answered with (once per host).

        The address is learned TENTATIVELY on sight: a filter that rewrote
        the answer of every resolver this machine can reach IS the blocker
        here, and the only other reading - the site's own servers all
        pointing at one Cisco/OpenDNS address while the site is fine - is
        not a real deployment (that range serves block pages). The proof
        that a name is filtered needs it to be announced twice, or the
        answer to come with a block-page CNAME (see learned_blockpage).
        """
        addrs = [ip for ip in (ips or []) if not is_sinkhole(ip)]
        if not addrs:
            return
        # A PROVEN METHOD RANKS ABOVE REMEMBERED MEMORY (DnsMethodTrust):
        # this answer came through the running resolver's plaintext
        # fallback, and diagnostics proved plaintext DNS is rewritten on
        # this network - so it is the filter's address, not the site's,
        # and the name is refused instead of used. 0.0.0.0 sinkholes stay
        # unrefused below (they are already an honest "blocked").
        if not any(is_sinkhole(x) for x in addrs):
            try:
                self._method_refusal()
            except AttributeError:      # a test double without the probe
                pass
            except FilteredAnswer as exc:
                self.log.warn(f"{host}: refused — {exc}. Using no other "
                              "method's answer for this name.")
                raise
        for ip in addrs:
            note_blockpage_address(ip)
        if is_filter_blockpage(addrs[0]):
            return          # the known Cisco/OpenDNS page: already logged
        self.log.debug(
            f"{host}: answered with {', '.join(addrs[:2])} by the plaintext "
            "fallback while every secure resolver failed - remembered as "
            "this network's block page until a real answer says otherwise "
            "(counted twice before a name is called filtered)")

    def _method_refusal(self, dns_answers=False):
        """Raise when the machine PROVED that this answer's method lies.

        The user's report: "some DNS have methods that may stop or
        ignore". When Diagnostics proved that the public plaintext servers
        are rewritten on this network, an answer that came from them is not
        this site's address - it is the filter's - so it is refused with
        the method named. No proof, no refusal: an unproven network is
        served exactly as before.

        Graded by how many independent answers prove it:
          - 2+ wrong answers: hard evidence, refuse immediately;
          - 1 wrong answer so far: still serve (no throwing good sessions
            away over one stale cache), but the next one decides;
          - nothing provable (a dead wire, a firewall): no refusal at all.
        """
        verdicts = getattr(self, "_trust_verdicts", None)
        if not verdicts:
            return
        state, why = verdicts.get("plain", (TRUSTED, ""))
        if state != UNTRUSTED:
            return
        n = int(getattr(self, "_plain_wrong", 0) or 0)
        if n < 2:
            return
        what = ("the plaintext answer" if not dns_answers
                else "plaintext DNS on this network")
        raise FilteredAnswer(
            f"{what} was proved to rewrite answers "
            f"({_REASON_TEXT.get(why, why)}) - refusing it")

    def _network_down(self):
        """True when the LAST lookups failed for NETWORK reasons.

        WinError 10051/10065 ("unreachable network/host") is the Wi-Fi or
        VPN being down, not this resolver misbehaving. The user's log shows
        six such moments in four hours, each one demoting Cloudflare,
        DNS.SB, AdGuard, ControlD, Google AND generating a WARN for every
        host looked up meanwhile - noise that reads like a broken install.
        """
        return time.time() < getattr(self, "_net_down_until", 0.0)


    def _cb_note(self, name, ok):
        msg = None
        lvl = None
        with self._lock:
            prev = self._cb_fail.get(name, 0)
            if ok:
                if prev >= self._CB_FAILS:
                    msg = (f"DoH {name}: working again after {prev} "
                           "consecutive failures — back in rotation")
                    lvl = "ok"
                self._cb_fail[name] = 0
                self._cb_open.pop(name, None)
                # OUTAGE ARTEFACTS ARE NOT EVIDENCE: cooldowns stamped
                # while the whole network was unreachable say nothing
                # about those resolvers, and keeping them made DNS stay
                # degraded for 5 minutes right after the network came
                # back - the moment the user is waiting for pages.
                _nd = getattr(self, "_net_down_seen", 0.0)
                if _nd and time.time() - _nd <= 300.0 and self._cb_open:
                    self._cb_open.clear()
                    self._net_down_seen = 0.0
            else:
                fails = prev + 1
                self._cb_fail[name] = fails
                # RE-ARM: the old `name not in self._cb_open` never set a
                # SECOND cooldown — after the first one expired, the stale
                # entry stayed in the map, every later failure hit the
                # `name in self._cb_open` guard, and the breaker was dead
                # for the rest of the session: the blocked resolver was
                # retried on EVERY lookup again (each miss a hedge slot
                # + 0.4 s latency). Re-arm whenever the existing cooldown
                # is absent or already expired.
                if fails >= self._CB_FAILS and not self._network_down():
                    until = self._cb_open.get(name)
                    if until is None or time.time() >= until:
                        self._cb_open[name] = time.time() + self._CB_COOLDOWN
                        # ROUND, NOT FLOOR: `// 60` printed "5.0 min" for
                        # 300 s (a float floor) and would print "0.0 min"
                        # for any sub-minute cooldown.
                        _mins = round(self._CB_COOLDOWN / 60.0, 1)
                        _mins = int(_mins) if _mins == int(_mins) else _mins
                        msg = (f"DoH {name}: failed {fails}× in a row — "
                               "demoted to LAST CHOICE in the resolver "
                               f"order for {_mins} min "
                               "(auto-retries; other resolvers keep serving)")
                        lvl = "warn"
        # LOG OUTSIDE the lock: the log sink writes to disk (fsync'd) —
        # logging while holding the resolver's global lock stalls every
        # concurrent lookup for the duration of the write
        if msg:
            self.log.warn(msg) if lvl == "warn" else self.log.ok(msg)

    def _cb_skip(self, name):
        """True when this resolver is in cooldown AND at least one other
        resolver is currently usable — a total outage skips nobody."""
        with self._lock:
            until = self._cb_open.get(name)
            if not until or time.time() >= until:
                return False            # not cooling
            for other in RESOLVERS:
                on = other[0]
                if on == name:
                    continue
                o = self._cb_open.get(on)
                if not o or time.time() >= o:
                    return True         # someone else is usable — sit out
            return False                # everyone cooling — keep trying

    def _note_latency(self, name, dt, ok=True):
        """Exponential moving average so slow resolvers (e.g. ~1s AdGuard)
        automatically drop to the back of the rotation."""
        with self._lock:
            prev = self._lat.get(name)
            if prev is None:
                self._lat[name] = max(0.01, dt)
            elif ok:
                self._lat[name] = 0.7 * prev + 0.3 * dt
            else:
                self._lat[name] = min(10.0, prev * 1.2 + 0.1)

    # (name matches _via_system's shape: same (host, qtype) signature)
    @staticmethod
    def _doh_transport_error(err):
        """A complete DoH phase failure that says more about the NETWORK
        than about any one name: transport/TLS failures, not a resolver
        that answered SERVFAIL or a sinkhole/filter verdict."""
        low = str(err or "").lower()
        if not low or "rcode" in low or "sinkhole" in low:
            return False
        return any(k in low for k in (
            "reset", "timed out", "timeout", "refused", "unreachable",
            "tls", "handshake", "eof", "no result", "connect", "network"))

    def _doh_phase_ok(self):
        with self._lock:
            self._doh_outage_strikes = 0
            self._doh_outage_until = 0.0

    def _doh_phase_fail(self, err):
        if not self._doh_transport_error(err):
            return
        with self._lock:
            self._doh_outage_strikes += 1
            if self._doh_outage_strikes >= 3:
                self._doh_outage_until = time.time() + 30.0

    @staticmethod
    def _doh_verdict_proves_health(note, filtered=False):
        """Does this DoH reply prove the ENCRYPTED path is healthy?

        Being REACHABLE is not the same as being HEALTHY. A single
        resolver's 'NODATA, single resolver' or 'NXDOMAIN (unconfirmed)'
        means the other resolvers errored - clearing the degraded flag on
        that reply logged 'Secure DNS is answering again' and turned the
        badge green while the encrypted path was still failing.
        """
        if filtered:
            return True             # a block page still came over DoH
        low = str(note or "").lower()
        if not low or low.startswith("error"):
            return False
        if "unconfirmed" in low or "single resolver" in low:
            return False
        return True                 # a verified verdict / real answer

    def _record_doh_verdict(self, note, filtered=False):
        """One place that turns a DoH reply into health bookkeeping.

        A FILTERED answer is NOT a clean lookup. It proves ONE resolver
        spoke to us - the one that served the block page - while the
        others on the same lookup may all have been transport-dead. This
        used to call _doh_phase_ok() unconditionally, which ZEROES the
        consecutive-failure count: a network where a single resolver
        answers block pages and the rest are unreachable could never reach
        the 3-strike / 30 s DoH cooldown, so every lookup re-paid the full
        hedge budget with no backoff at all. It still proves the DoH phase
        is alive (the badge must not stay "unreachable"), so the badge is
        refreshed and the strike count is left alone.
        """
        if filtered:
            # the encrypted path answered: recover the badge, keep the
            # strikes that the failed resolvers of THIS lookup earned.
            self._note_doh_healthy()
            return
        self._doh_phase_ok()        # the resolver DID talk to us
        if self._doh_verdict_proves_health(note, filtered):
            self._note_doh_healthy()

    def _via_doh(self, host, qtype):
        n = len(RESOLVERS)
        with self._lock:
            cooling = time.time() < self._doh_outage_until
        if cooling:
            return [], 120, None
        with self._lock:
            order = [RESOLVERS[(self._start_idx + i) % n] for i in range(n)]
            self._start_idx = (self._start_idx + 1) % n
        # SNI-less first, then fastest — measured latency beats fixed
        # rotation WITHIN each class. A resolver known to fall back to
        # hostname SNI ('host' mode: its cert had no IP SAN) is demoted so
        # the name-invisible resolvers serve most lookups; it still gets
        # tried (never skipped) and flips back to the front the moment a
        # fresh connection validates by IP again.
        order.sort(key=lambda r: self._lat.get(r[0], 1.0))
        order.sort(key=lambda r: 1 if self._sni_mode.get(r[0]) == "host" else 0)
        # circuit breaker: cooling resolvers drop to the BACK of the order.
        # They are demoted, never skipped outright — a total outage still
        # reaches them, and they keep getting occasional probes so recovery
        # is detected without waiting out the full cooldown.
        order.sort(key=lambda r: 1 if self._cb_skip(r[0]) else 0)
        query = dnsmsg.encode_query(host, qtype)
        rec = "AAAA" if qtype == dnsmsg.TYPE_AAAA else "A"

        # HEDGED execution: at most 2 resolver attempts in flight. The 2nd
        # launches 0.4 s after the 1st if it has not answered (if DoH IPs
        # are blocked, the old strict sequence burned ~14 s before TCP
        # fallback). First usable answer wins; the rest are abandoned (their
        # connections release/drop inside _doh_attempt, which runs to
        # completion in its worker thread regardless).
        holders = {}                      # idx -> [attempt result]
        ready = set()                     # completed attempt indices
        inflight = []                     # running attempt indices (launch order)
        done_cv = threading.Condition()   # workers notify on completion —
        # the old loop polled thread.is_alive() every 20 ms, waking the
        # calling thread ~50x/s during EVERY lookup: a real CPU cost on
        # 2-core machines with many parallel connections (and it added up
        # to 20 ms of latency per lookup). The condition wake is instant.
        state = {"next": 0, "hedge_deadline": None}

        def _launch(i):
            name, dns_host, ip = order[i]
            holders[i] = []

            def run():
                try:
                    holders[i].append(
                        self._doh_attempt(name, dns_host, ip, host, qtype, query))
                finally:
                    with done_cv:
                        ready.add(i)
                        done_cv.notify_all()

            try:
                threading.Thread(target=run, daemon=True).start()
            except RuntimeError:
                # cannot start a thread (thread budget exhausted on a loaded
                # low-end machine) — run the attempt INLINE instead of losing
                # the whole lookup; the finally above still signals done_cv
                run()
            inflight.append(i)

        result = None # ('pos', ips, ttl) winner
        verified = None # CNAME-path VerifiedNegative message
        nx_votes = [] # resolver names that voted NXDOMAIN
        nodata = []
        filtered = [] # filter block page/sinkhole: spoke, not an outage
        last_err = None
        # TOTAL PHASE BUDGET: on a DoH-blocked network every candidate
        # connect eats its full timeout (primary + alternates, 3.5 s
        # each) — the rotation through ALL resolvers used to take
        # ~17 s before the plaintext fallbacks even started, and the
        # first lookup of every domain paid it. Past the budget no NEW
        # attempt is launched; in-flight ones get a short grace to
        # land (their verdicts still count), then the phase returns
        # whatever it has. The per-domain bypass then keeps the next
        # lookups of the same host fast.
        state["budget_end"] = time.time() + self._VIA_DOH_BUDGET
        if n:
            _launch(0)
            state["next"] = 1
            state["hedge_deadline"] = time.time() + 0.4
        while result is None and verified is None and (inflight or state["next"] < n):
            # budget spent: no further launches; give in-flight
            # attempts a 1 s grace to land, then abandon (their
            # threads complete and release their pooled connections
            # regardless)
            if time.time() >= state["budget_end"]:
                if not inflight or time.time() >= state["budget_end"] + 1.0:
                    break
            # keep up to 2 attempts in flight (2nd hedges 0.4 s behind the 1st)
            # (the deadline is None only before the first launch, when the
            # inflight check already short-circuits — made explicit here so
            # that is provable, not just true)
            deadline = state["hedge_deadline"]
            if (len(inflight) < 2 and state["next"] < n
                    and time.time() < state["budget_end"]
                    and (len(inflight) == 0
                         or (deadline is not None and time.time() >= deadline))):
                _launch(state["next"])
                state["next"] += 1
                state["hedge_deadline"] = time.time() + 0.4
                continue
            if not inflight:
                break
            # event-driven wait: workers notify the moment an attempt
            # finishes; the timeout only bounds the hedge-deadline checks
            if not ready:
                timeout = 0.05
                if state["hedge_deadline"] is not None:
                    timeout = max(0.01, min(timeout,
                                            state["hedge_deadline"] - time.time()))
                with done_cv:
                    if not ready:
                        done_cv.wait(timeout)
            if not ready:
                continue          # hedge deadline may have passed — loop
            done_idx = next((i for i in inflight if i in ready), None)
            if done_idx is None:
                continue
            ready.discard(done_idx)
            inflight.remove(done_idx)
            res = holders[done_idx][0] if holders[done_idx] else (
                "err", f"{done_idx}: no result", None)
            kind = res[0]
            if kind == "pos":
                result = res
                break
            if kind == "verified_neg":
                verified = res[1]
                break
            if kind == "filtered":
                # The resolver ANSWERED with a DNS-filter block page or a
                # sinkhole. That is not a transport failure: do not cool it
                # down or mark Secure DNS degraded (which sent the next
                # lookup to poisoned plaintext).
                filtered.append(res[1])
                continue
            if kind == "nx":
                nx_votes.append(res[1])
                if len(set(nx_votes)) >= 2:
                    verified = (f"{host}: NXDOMAIN (verified via DoH "
                                f"{', '.join(sorted(set(nx_votes)))})")
                    break
            elif kind == "nodata":
                nodata.append(res[1])
            else:
                last_err = res[1]
        if verified:
            # an authoritative DoH NXDOMAIN/NODATA is still a HEALTHY
            # encrypted answer: clear a stale "degraded" badge instead of
            # leaving it up until a positive domain happens to be looked up
            self._doh_phase_ok()
            self._note_doh_healthy()
            raise VerifiedNegative(verified)
        if result:
            self._doh_phase_ok()
            return result[1], result[2], None

        # NXDOMAIN is a VOTE, not an immediate verdict: one filtering
        # resolver (AdGuard, ControlD) can NXDOMAIN a name the others
        # resolve. Positive answers already won above; two DIFFERENT
        # resolvers agreeing is a verified negative; a single vote stays
        # unconfirmed and lets _via_tcp_dns act as the second opinion.
        # (the 2-vote NX verdict already raised INSIDE the loop the moment
        # the second distinct vote arrived — the duplicate check that used
        # to sit here was unreachable)
        note = None
        if nodata:
            # NODATA is a VOTE too. AdGuard/ControlD apply blocklists
            # and can answer NODATA for a name the other resolvers
            # resolve; a single such vote used to be called 'verified',
            # skipping the plaintext second opinion and caching a false
            # dead domain for five minutes. Two DIFFERENT resolvers
            # agreeing is a verdict; one voter lets TCP/UDP/system DNS
            # decide.
            voters = sorted(set(nodata))
            if len(voters) >= 2:
                note = (f"no {rec} records (NODATA, verified via DoH "
                        f"{', '.join(voters)})")
            else:
                note = (f"no {rec} records (NODATA, single resolver "
                        f"{voters[0]})")
            self.log.debug(f"DoH verdict for {host}: {note} "
                           f"(other resolvers: {last_err})")
        elif nx_votes:
            note = "NXDOMAIN (unconfirmed, single resolver)"
            self.log.debug(f"DoH verdict for {host}: {note} "
                           f"(other resolvers: {last_err})")
        elif last_err:
            # policy verdicts (sinkhole/empty) are expected for ad domains —
            # DEBUG keeps the detail without spamming WARN on every retry
            level = "debug" if ("sinkhole" in last_err or "rcode 0" in last_err
                                or "no answer" in last_err) else "warn"
            getattr(self.log, level)(f"DoH failed for {host}: {last_err}")
        if filtered:
            # A filter/block page still proves the resolver was REACHABLE.
            # Leaving the Secure-DNS badge "unreachable" after every
            # filtered answer was a stale false alarm.
            self._record_doh_verdict(None, filtered=True)
        if note:
            self._record_doh_verdict(note)
        elif last_err and not filtered:
            self._doh_phase_fail(last_err)
        return [], 120, note

    def _doh_attempt(self, name, dns_host, ip, host, qtype, query):
        """One resolver attempt, fully self-contained (checkout, retries,
        release). Returns ('pos', ips, ttl) | ('nx', name) | ('nodata', name)
        | ('verified_neg', msg) | ('err', msg). Never raises (except nothing
        escapes — failures come back as results)."""
        conn = None
        t0 = time.time()
        try:
            # CONNECT-PHASE retry across the resolver's IPs: a firewall
            # that blocks the well-known resolver IP (Umbrella-protected
            # networks) usually leaves the provider's alternate anycast
            # IP reachable. Connect-phase failures only — a death AFTER
            # the session is up is the existing fresh-session retry's
            # job, and a resolver that ANSWERS (NXDOMAIN) is evidence,
            # never a reason to hop IPs.
            _cand_err = None
            worked_ip = ip     # the endpoint that actually checked out
            for _cand in [ip] + RESOLVER_ALTS.get(name, []):
                try:
                    conn = self._doh_session(name, dns_host, _cand)
                    # the endpoint that ACTUALLY backs the connection —
                    # _doh_session may return a POOLED conn created for a
                    # different candidate IP (an earlier lookup's live TLS
                    # session), so `_cand` could name the very IP the
                    # firewall blocks while the conn works fine via
                    # another anycast address. conn.ip makes the
                    # session-death reconnect dial what really worked.
                    worked_ip = conn.ip
                    break
                except ssl.SSLCertVerificationError:
                    # certificate verification fails IDENTICALLY on every
                    # IP of the resolver (same chain) — alternates cannot
                    # help, and swallowing it here would mask the
                    # local-trust-store warn the outer handler emits
                    raise
                except (OSError, ResolveError) as cand_exc:
                    _cand_err = cand_exc
                    conn = None
                    # STAMP EVERY CANDIDATE, NOT ONLY THE LAST: the
                    # alternates are tried over the same dead network, and
                    # with only the final one stamped a resolver whose
                    # FIRST candidate said 10051 and whose third said
                    # "connect timeout" was demoted anyway - the log's
                    # "unreachable host" plus a "failed 3x, demoted" for
                    # the same resolver in the same second.
                    self._stamp_net_down(cand_exc)
            if conn is None:
                # NETWORK-DOWN MARKER: an unreachable network/host is the
                # CONNECTION, not this resolver. Stamp it so the
                # breaker stops demoting resolvers (and so the
                # per-host WARNs can say "network down").
                self._stamp_net_down(_cand_err)
                self._note_os_blocked(_cand_err, f"DoH {name}")
                raise ResolveError(
                    f"{name}: no reachable endpoint ({_cand_err})")
            try:
                resp = conn.request(dns_host, query)
            except (OSError, ResolveError, ssl.SSLError, ValueError) as exc:
                # pooled session died (idle timeout, RST) — one fresh retry.
                # Release the checkout BEFORE dropping so a waiter on the
                # dying connection's lock is freed instead of stalling.
                self._release_doh(conn)
                self._drop_doh_session(name, conn)
                conn = None
                self.log.debug(f"DoH {name}: session dropped ({exc}), reconnecting")
                # reconnect to the endpoint that WORKED, not the original
                # argument: on a firewall that blocks the primary IP, the
                # alternate checked out fine — dialing the blocked IP here
                # would turn a recoverable session death into a resolver
                # failure for every pooled-session retry
                conn = self._doh_session(name, dns_host, worked_ip)
                resp = conn.request(dns_host, query)
            if not resp:
                raise ResolveError("empty response")
            rcode, answers = dnsmsg.parse_response(resp, qname=host)
            dt = time.time() - t0
            # Do not mark a resolver healthy until its RCODE is usable:
            # a resolver stuck on SERVFAIL/REFUSED was reset to healthy on
            # every reply and never demoted by the breaker.
            # LOG-VOLUME FIX: a fast successful rcode=0 answer is already
            # covered by the aggregate 'resolve host -> ips (ttl)' line
            # — logging both doubled the debug volume of a busy page
            # (an ad-storm session hit 2 DoH lines per lookup). Keep
            # the per-resolver line only when it carries NEW
            # information: a non-zero rcode or a slow answer.
            if rcode != 0 or dt >= 0.5:
                self.log.debug(f"DoH {name}: {host} rcode={rcode} "
                               f"in {dt:.2f}s")
            if rcode == 3:
                self._note_latency(name, dt, ok=True)
                self._cb_note(name, ok=True)  # spoke authoritatively → reset
                return ("nx", name, None)
            if rcode != 0:
                self._note_latency(name, dt, ok=False)
                self._cb_note(name, ok=False)
                # a resolver that answers with an ERROR CODE is "stopping":
                # prove the network off this request's path (rate limited)
                self._trust_watch_async(self.cfg.chunk_size,
                                        self._doh_upstream())
                return ("err", f"{name}: rcode {rcode}", None)
            self._note_latency(name, dt, ok=True)
            self._cb_note(name, ok=True)
            _cname_bp = next(
                (v for (_n, t, _ttl, v) in answers
                 if t == 5 and is_filter_blockpage_name(v)), None)
            if _cname_bp:
                self.log.debug(
                    f"DoH {name}: {host} CNAME points at a DNS-filter "
                    f"block page ({_cname_bp}) — treated as no answer")
                return ("filtered",
                        f"{name}: CNAME block page {_cname_bp}", None)
            ips = dnsmsg.extract_ips(answers, qtype)
            _mt = _min_ttl(answers)   # 0 is a REAL TTL (see the UDP path)
            ttl = _mt if _mt is not None else 120
            blocked = [ip2 for ip2 in ips if is_sinkhole(ip2)]
            if blocked:
                ips = [ip2 for ip2 in ips if not is_sinkhole(ip2)]
                self.log.debug(
                    f"DoH {name}: {host} returned a sinkhole/blocked answer "
                    f"({', '.join(blocked)}) — "
                    + ("trying next resolver" if not ips else "using remaining addresses"))
                if not ips:
                    return ("filtered",
                            f"{name}: blocked (sinkhole)", None)
            blockpage = [ip2 for ip2 in ips if is_filter_blockpage(ip2)]
            if blockpage:
                ips = [ip2 for ip2 in ips if not is_filter_blockpage(ip2)]
                self.log.debug(
                    f"DoH {name}: {host} resolved to a DNS-filter block "
                    f"page ({', '.join(blockpage)}) — treated as no answer")
                if not ips:
                    return ("filtered",
                            f"{name}: filter block page", None)
            if not ips and answers:
                # CNAME chain: follow aliases on the same pooled session.
                # A resolver may return only the NEXT alias (not the full
                # chain + A), so following exactly one hop used to report
                # NODATA for a valid multi-hop name.
                _answers = answers
                _hops = 0
                while _hops < 4:
                    _follow = next(
                        (v for (_n, t, _ttl, v) in _answers if t == 5),
                        None)
                    if not _follow:
                        break
                    if is_filter_blockpage_name(_follow):
                        self.log.debug(
                            f"DoH {name}: {host} CNAME chain reaches a "
                            f"DNS-filter block page ({_follow})")
                        return ("filtered",
                                f"{name}: CNAME block page {_follow}", None)
                    _hops += 1
                    follow = dnsmsg.encode_query(_follow, qtype)
                    try:
                        resp2 = conn.request(dns_host, follow)
                    except (OSError, ResolveError, ssl.SSLError, ValueError):
                        self._release_doh(conn)
                        self._drop_doh_session(name, conn)
                        conn = None     # cleared BEFORE reconnecting
                        conn = self._doh_session(name, dns_host, worked_ip)
                        resp2 = conn.request(dns_host, follow)
                    _rc, ans2 = dnsmsg.parse_response(resp2, qname=_follow)
                    if _rc == 3:
                        self._cb_note(name, ok=True)
                        return ("nx", name, None)
                    if _rc != 0:
                        # a SERVFAIL/REFUSED alias follow-up is resolver
                        # unhealthy evidence too (same rule as the direct
                        # rcode path), not a healthy empty answer.
                        self._cb_note(name, ok=False)
                        return ("err",
                                f"{name}: rcode {_rc} on CNAME follow-up",
                                None)
                    ips = dnsmsg.extract_ips(ans2, qtype)
                    _blocked2 = [x for x in ips if is_sinkhole(x)]
                    if _blocked2:
                        ips = [x for x in ips if not is_sinkhole(x)]
                        self.log.debug(
                            f"DoH {name}: CNAME target {_follow} returned "
                            f"sinkhole answer(s) {', '.join(_blocked2)}")
                        if not ips:
                            return ("filtered",
                                    f"{name}: CNAME target sinkhole",
                                    None)
                    _blockpage2 = [x for x in ips
                                   if is_filter_blockpage(x)]
                    if _blockpage2:
                        ips = [x for x in ips
                               if not is_filter_blockpage(x)]
                        self.log.debug(
                            f"DoH {name}: CNAME target {_follow} returned "
                            f"a DNS-filter block page {', '.join(_blockpage2)}")
                        if not ips:
                            return ("filtered",
                                    f"{name}: CNAME target filter page",
                                    None)
                    _mt2 = _min_ttl(ans2)
                    if _mt2 is not None:
                        ttl = _mt2
                    if ips:
                        break
                    _answers = ans2
                if not ips and _hops >= 4:
                    return ("err", f"{name}: CNAME chain too deep", None)
            with self._lock:
                self.verbose_stats[name] = self.verbose_stats.get(name, 0) + 1
            if ips:
                # every positive DoH answer (winner or late hedge finisher)
                # seeds the alternate-address pool: other resolvers of the
                # same service answer different geo edges, and a host
                # whose single resolved edge is dead needs exactly these
                self._record_alt_addrs(host, ips)
                return ("pos", ips, ttl)
            # rcode 0 with no usable records: the name exists but has no
            # address records right now (NODATA) — a TRUSTED verdict from
            # this resolver (it spoke authoritatively over DoH)
            return ("nodata", name, None)
        except VerifiedNegative as exc:
            return ("verified_neg", str(exc), None)
        except (OSError, ResolveError, ValueError, ssl.SSLError) as exc:
            self._note_latency(name, time.time() - t0, ok=False)
            self._cb_note(name, ok=False)     # transport failure → breaker
            # the resolver name must appear ONCE in the reported error:
            # an inner failure that already carries the prefix (the
            # candidate loop's 'no reachable endpoint') used to return
            # 'Google: Google: no reachable endpoint (...)' after the
            # outer f"{name}: {exc}" re-prefixed it
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                # A LOCAL trust-store gap, not a network block: the
                # machine's certificate store is missing the root this
                # resolver's chain needs (managed laptops with trimmed
                # stores and some AV products are the classic case). The
                # other resolvers carry the load (their roots are intact),
                # but at DEBUG nobody could ever see WHY one resolver is
                # silently skipped — say it once per resolver per session.
                with self._lock:
                    first_cert_fail = not self._cert_warned.get(name)
                    self._cert_warned[name] = True
                if first_cert_fail:
                    self.log.warn(
                        f"DoH {name}: certificate verification failed "
                        "(unable to get local issuer certificate) — this "
                        "machine's certificate store is missing the root "
                        "that resolver's chain needs (a managed or "
                        "antivirus-trimmed store is the usual cause). HookIP "
                        "demotes this resolver and the others keep serving; "
                        "verification is never disabled.")
            self.log.debug(f"DoH {name} failed: {exc}")
            # A RESOLVER THAT DOES NOT ANSWER IS "STOPPING OR IGNORING":
            # prove the network in the background (rate limited, never on
            # this request's path) so the diagnostics can say whether the
            # endpoint is blocked, refusing, or simply unreachable
            try:
                self._trust_watch_async(self.cfg.chunk_size,
                                        self._doh_upstream())
            except AttributeError:      # a test double without the probe
                pass
            msg = str(exc)
            prefix = name + ": "
            if msg.startswith(prefix):
                msg = msg[len(prefix):]   # inner message already carried it
            return ("err", prefix + msg, None)
        except Exception as exc:  # noqa: BLE001 — an unexpected exception
            # used to kill the worker thread and the attempt became 'no
            # result'; counting it toward the breaker keeps the resolver
            # from being retried forever while it is broken
            self._note_latency(name, time.time() - t0, ok=False)
            self._cb_note(name, ok=False)
            self.log.debug(f"DoH {name} failed: "
                           f"{type(exc).__name__}: {exc}")
            return ("err", f"{name}: {type(exc).__name__}: {exc}", None)
        finally:
            if conn is not None:
                self._release_doh(conn)

    def _via_tcp_dns(self, host, qtype, doh_nx_vote=False):
        """Plaintext DNS-over-TCP fallback. NXDOMAIN here is trusted only
        as a SECOND OPINION, and NEVER a single one: a network middlebox
        in the path can inject a plaintext DNS response into a TCP flow
        it can see, so one injected NXDOMAIN must never turn an existing
        unconfirmed DoH vote into a hard refusal. Two DIFFERENT TCP
        servers must agree - whether confirming a DoH vote or standing
        alone (DoH disabled / unreachable).

        Every fallback server is tried. The old loop returned ([], 120)
        from INSIDE it, so a blocked 1.1.1.1:53 meant 8.8.8.8:53 and
        9.9.9.9:53 were never consulted (the common 'DoH blocked, port
        53 only partly open' case)."""
        query = dnsmsg.encode_query(host, qtype)
        nx_seen: list = []
        # Consensus evidence for the caller: which public servers said
        # "no such name". Two agreeing servers are the same evidence the
        # NX vote uses; the caller needs it to decide whether to STAMP
        # a negative cache entry (and keep attackers from doing it).
        refused: list = []
        # Fast fallback: public TCP DNS answers in milliseconds. The old
        # 20 s total could make a DNS outage stall the app for half a
        # minute after DoH already failed; 10 s still covers slow links.
        deadline = time.time() + 10.0  # total, not per server
        _all_unreachable = True      # network outage, not a blocked port
        for ip in self._tcp_dns_servers():
            if time.time() >= deadline:
                break
            try:
                with socket.create_connection((ip, 53), timeout=3) as s:
                    s.sendall(struct.pack(">H", len(query)) + query)
                    # TOTAL exchange deadline: a stream dribbling one
                    # byte every 3.9 s never trips the socket timeout.
                    tcp_deadline = min(time.time() + 6.0, deadline)
                    ln = b""
                    while len(ln) < 2 and time.time() < tcp_deadline:
                        part = s.recv(2 - len(ln))
                        if not part:
                            break
                        ln += part
                    if len(ln) < 2:
                        continue
                    need = int.from_bytes(ln, "big")
                    if need <= 0:
                        continue
                    resp = b""
                    while len(resp) < need and time.time() < tcp_deadline:
                        part = s.recv(4096)
                        if not part:
                            break
                        resp += part
                    if len(resp) < need:
                        continue  # cut/short reply - next server
                    if not dnsmsg.response_matches_query(resp, query):
                        self.log.debug(
                            f"TCP DNS {ip}: reply question/flags mismatch - "
                            "ignored")
                        continue
                    if _dns_truncated(resp):
                        self.log.debug(
                            f"TCP DNS {ip}: truncated reply (TC) - ignored")
                        continue
                    rcode, answers = dnsmsg.parse_response(resp,
                                                           qname=host)
                    if rcode == 3:
                        nx_seen.append(ip)
                        self._last_nx_servers = list(nx_seen)
                        if len(nx_seen) >= 2:
                            if doh_nx_vote:
                                raise VerifiedNegative(
                                    f"{host}: NXDOMAIN (verified via DoH "
                                    f"+ TCP DNS {nx_seen[0]} + "
                                    f"{nx_seen[1]})")
                            if not self.cfg.doh_enabled:
                                # User opted out of secure DNS: two plaintext
                                # servers are the best evidence available.
                                raise VerifiedNegative(
                                    f"{host}: NXDOMAIN (verified via TCP DNS "
                                    f"{nx_seen[0]} + {nx_seen[1]})")
                            # SCHOOL/WORK BLOCKLIST FIX: two TCP servers are
                            # both reachable through the same intercepting
                            # network. Treating their NXDOMAIN as verified
                            # poison-cached a legitimate site for 300 s while
                            # DoH was merely unreachable. Unverified negative:
                            # KEEP ASKING the remaining servers - two
                            # intercepting resolvers must not hide the one
                            # that still resolves the name (the old raise
                            # aborted the whole loop here). The verified
                            # verdict is decided after the full list.
                            continue
                        continue
                    ips = dnsmsg.extract_ips(answers, qtype)
                    if ips:
                        self.log.debug(f"TCP DNS {ip}: {host} -> {ips[0]}")
                        if type(self)._via_tcp_dns is Resolver._via_tcp_dns:
                            # (a test double that swapped this method is
                            # not evidence about the network)
                            note_ips = [x for x in ips if not is_sinkhole(x)]
                            if note_ips and is_filter_blockpage(note_ips[0]):
                                self._learn_blockpage(host, ips, answers)
                            elif note_ips:
                                # a PROVEN rewritten wire outranks the
                                # remembered per-host bypass: no bypass is
                                # recorded for a session that was told (by
                                # diagnostics) that this method lies here
                                self._method_refusal(dns_answers=True)
                        _mt = _min_ttl(answers)
                        return ips, (_mt if _mt is not None else 120)
            except FilteredAnswer as exc:
                self.log.warn(f"{host}: refused — {exc}. Using no other "
                              "method's answer for this name.")
                raise
            except (OSError, ValueError) as exc:
                self.log.debug(f"TCP DNS {ip} failed: {exc}")
                self._stamp_net_down(exc)
                self._note_dns_port_blocked(exc)
                self._note_os_blocked(exc, f"plaintext DNS {ip}")
                # an OS refusal is 'nothing got out', exactly like an
                # unreachable network - the old test only knew 10051/10065,
                # so a firewall block was reported as a blocked PORT
                from .proxy import _os_refused
                if _os_refused(exc):
                    # The local OS refused the socket: a firewall/local
                    # policy block, not proof the network is down. Keep it
                    # out of the 'every server unreachable' verdict and let
                    # the specific OS-blocked warning be the diagnostic.
                    refused.append(ip)
                elif "10051" not in str(exc) and "10065" not in str(exc):
                    _all_unreachable = False
                continue
        if len(nx_seen) >= 2 and self.cfg.doh_enabled and not doh_nx_vote:
            # every TCP server has been asked: the two (or more) NXDOMAINs
            # are still only plaintext evidence, so this is an unverified
            # negative, not a 300 s dead-domain verdict
            raise ResolveError(
                f"{host}: NXDOMAIN from plaintext TCP DNS only — not "
                "verified while secure DNS is enabled")
        if _all_unreachable and not refused:
            # EVERY plaintext server was UNREACHABLE (not blocking port 53):
            # that is the network being down. The per-host "DNS fallback
            # chain exhausted" line and the caller's no-address WARN both
            # say "network or DNS problem, or a very new domain" - name
            # the real one so a user does not chase a phantom dead domain.
            self.log.debug(
                f"{host}: every plaintext DNS server was unreachable "
                "(network down), not a dead domain")
        return [], 120

    def _via_udp_dns(self, host, qtype):
        # 0x20 randomization: UDP is the most spoofable fallback, so the
        # query uses mixed-case letters and the answer must echo them.
        query = dnsmsg.encode_query(host, qtype, randomize_case=True)
        qid = query[:2]  # transaction ID echoed by replies
        deadline = time.time() + 5.0
        for ip in self._udp_dns_servers():
            if time.time() >= deadline:
                break
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.settimeout(2)
                # connect() so the kernel filters datagrams from other
                # sources - never accept a reply from ANYONE.
                s.connect((ip, 53))
                s.send(query)
                resp = s.recv(4096)
            except OSError as exc:
                s.close()
                self.log.debug(f"UDP DNS {ip} failed: {exc}")
                self._stamp_net_down(exc)
                self._note_dns_port_blocked(exc)
                self._note_os_blocked(exc, f"plaintext DNS {ip}")
                continue
            s.close()
            if resp[:2] != qid:
                self.log.debug(
                    f"UDP DNS {ip}: reply transaction ID mismatch - ignored")
                continue
            if not dnsmsg.response_matches_query(
                    resp, query, case_sensitive=True):
                self.log.debug(
                    f"UDP DNS {ip}: reply question/flags/case mismatch - "
                    "ignored")
                continue
            if _dns_truncated(resp):
                # UDP answers are 512-byte limited; a truncated section is
                # a PARTIAL address list - and a spoofed TC is a cheap way
                # to push the resolver onto a weaker channel.
                self.log.debug(
                    f"UDP DNS {ip}: truncated reply (TC) - ignored")
                continue
            try:
                rcode, answers = dnsmsg.parse_response(resp, qname=host)
                # NXDOMAIN over plaintext UDP is NOT trusted (injectable)
                if rcode != 0:
                    continue
                ips = dnsmsg.extract_ips(answers, qtype)
                if ips:
                    self._last_udp_source = ip
                    self.log.debug(f"UDP DNS {ip}: {host} -> {ips[0]}")
                    if type(self)._via_udp_dns is Resolver._via_udp_dns:
                        note_ips = [x for x in ips if not is_sinkhole(x)]
                        if note_ips and is_filter_blockpage(note_ips[0]):
                            self._learn_blockpage(host, ips, answers)
                        elif note_ips:
                            self._method_refusal(dns_answers=True)
                    _mt = _min_ttl(answers)
                    return ips, (_mt if _mt is not None else 120)
            except FilteredAnswer as exc:
                self.log.warn(f"{host}: refused — {exc}. Using no other "
                              "method's answer for this name.")
                raise
            except ValueError as exc:
                self.log.debug(
                    f"UDP DNS {ip}: unparseable response ({exc})")
                continue
        return [], 120

    # (tests monkeypatch this method by name — keep the exact name)
    def _via_system(self, host, qtype) -> tuple[list, int]:
        # getaddrinfo has no timeout and a blackholed Windows resolver can
        # hold it for MINUTES. Bound the wait (the thread is a daemon and
        # finishes on its own); the caller then fails fast enough for the
        # application to retry instead of watching a 4-minute connect.
        seen: list = []
        now = time.monotonic()
        with self._sys_dns_lock:
            if now < self._sys_dns_until:
                self.log.debug(
                    f"system DNS for {host} suppressed — the last "
                    "getaddrinfo call is still blocked (DNS outage)")
                return [], 120
            running = self._sys_dns_thread
            if running is not None and running.is_alive():
                self.log.debug(
                    f"system DNS for {host} suppressed — getaddrinfo for "
                    "an earlier host is still blocked (DNS outage)")
                return [], 120

        def work():
            try:
                family = (socket.AF_INET6 if qtype == dnsmsg.TYPE_AAAA
                          else socket.AF_INET)
                infos = socket.getaddrinfo(host, None, family,
                                           socket.SOCK_STREAM)
                for info in infos:
                    ip = info[4][0]
                    if ip not in seen:
                        seen.append(ip)
            except OSError:
                pass
            # A PINNED NAME (the hosts file, or a managed MDM/AV block
            # listing) is answered by the OS BEFORE any DNS server - and
            # that file is admin-owned, so HookIP cannot read it. When the
            # OS answer disagrees with what every secure resolver would say
            # it is NOT a "split-horizon LAN answer" worth trusting: the
            # mapping would quietly override HookIP for that name while the
            # proxy works perfectly for every other site.
            if seen and qtype == dnsmsg.TYPE_A and _public_hostname(
                    host, getattr(self.cfg, "excluded", ()) or ()):
                try:
                    self._pinned_ips[host] = (time.time(), list(seen))
                except AttributeError:
                    self._pinned_ips = {host: (time.time(), list(seen))}

        t = threading.Thread(target=work, name="hookip-sysdns", daemon=True)
        with self._sys_dns_lock:
            self._sys_dns_thread = t
        t.start()
        t.join(self._SYSTEM_DNS_TIMEOUT)
        if t.is_alive():
            with self._sys_dns_lock:
                self._sys_dns_until = time.monotonic() + 5.0
            self.log.debug(
                f"system DNS for {host} still blocked after "
                f"{self._SYSTEM_DNS_TIMEOUT:.0f}s — giving up this lookup "
                "(the OS resolver can stall for minutes on a dead network; "
                "the next 5 s of lookups share this one blocked call)")
            return [], 120
        with self._sys_dns_lock:
            if self._sys_dns_thread is t:
                self._sys_dns_thread = None
        return seen, 60

    def cache_stats(self):
        """(positive entries, negative/NXDOMAIN entries) currently held."""
        with self._lock:
            now = time.time()
            pos = sum(1 for e in self._cache.values() if e[0] > now)
            neg = sum(1 for e in self._neg_cache.values() if e[0] > now)
        return pos, neg

    def cache_hosts(self):
        """Distinct HOST names currently cached. The cache keys are
        (host, qtype) tuples — returning them raw made the 'Clear DNS
        cache' log line crash on ", ".join()."""
        with self._lock:
            now = time.time()
            return sorted({h for (h, _q), e in self._cache.items()
                           if e[0] > now})

    def pop_positive(self, host, qtype=dnsmsg.TYPE_A):
        """Drop the POSITIVE cache entries for `host` (both record types by
        default); True when something was actually dropped. Used when every
        address a host resolved to failed at the CONNECT phase: a timed-out
        IP cached for the rest of its ttl would be replayed verbatim by
        every retry — a fresh lookup (rotation may even pick a different
        resolver) is the only chance of a different answer. Negatives are
        never touched: a verified NXDOMAIN is a verdict, not a flaky IP."""
        with self._lock:
            dropped = False
            for qt in ({qtype, dnsmsg.TYPE_AAAA}
                       if qtype == dnsmsg.TYPE_A else {qtype, dnsmsg.TYPE_A}):
                if self._cache.pop((host, qt), None) is not None:
                    dropped = True
                self._stale_since.pop((host, qt), None)
            # ALTERNATE EDGES: they were learned for the dead answer too;
            # leaving them made _connect_with_alternates race the same dead
            # regional edge again after a cache-bust.
            self._alt_addrs.pop(host, None)
            return dropped

    def clear_cache(self):
        with self._lock:
            self._cache.clear()
            self._neg_cache.clear()
            # the OTHER caches the button's name promises: the per-domain
            # secure-DNS bypass list survived 'Clear DNS cache' (a user
            # clearing the cache to re-test a domain would still see the
            # diagnostics row claim it was force-ignored) and the stale
            # / tamper bookkeeping pointed at entries that no longer exist
            self._doh_bypass.clear()
            self._stale_since.clear()
            self._nx_flip_warned.clear()
            self._spoof_warned.clear()
            self._alt_addrs.clear()
        with self._pool_lock:
            for pool in self._pool.values():
                for conn in pool:
                    if self._lock_held(conn):
                        # CHECKED OUT and mid-request: yanking its socket
                        # used to fail an in-flight lookup for no reason
                        # (the 'Clear DNS cache' button killed a query the
                        # user did not ask to cancel). Mark it dead so the
                        # next request on it fails fast and the holder's
                        # own retry path closes it — never reused again.
                        conn.alive = False
                    else:
                        conn.close()
            self._pool.clear()


def _min_ttl(answers):
    """Smallest TTL among the records that make up the answer — A/AAAA
    AND the CNAME chain that produced them. The CNAME's own TTL was
    ignored: an alias with TTL 30 pointing at an A record with TTL 300
    was cached for 300 s, serving the alias's addresses long after the
    alias itself had expired (renamed/repointed hosts kept their old
    destination for the full A-record ttl)."""
    ttls = [ttl for (_n, t, ttl, _v) in answers
            if t in (dnsmsg.TYPE_A, dnsmsg.TYPE_AAAA, 5)]
    return min(ttls) if ttls else None


def _is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except (OSError, ValueError):
            continue
    return False
