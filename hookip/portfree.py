"""ONE definition of "this loopback port is usable", shared by every side.

Three places asked the same question in three slightly different ways:

  * the Settings field's live probe  (socket + SO_EXCLUSIVEADDRUSE + bind)
  * the "Find free" button            (its own copy of the same code)
  * ``Proxy._bind_listener``          (the bind that actually decides)

Copies drift, and this one has consequences: a probe that says "free" for a
port Windows will refuse at Start is a false promise, and a loopback port
is the one number every bypass app points at. So the verdict lives here,
once, and every side reports the same ``reason`` sentence.

WHAT THIS CANNOT FIX (measured on this build, standard user):

  * A SO_REUSEADDR squatter that binds the port BEFORE HookIP makes our
    exclusive bind fail (WinError 10048). Nothing in user space can evict
    it; the only answer is a different port, which is exactly what the
    fallback in ``Proxy._bind_listener`` already does.
  * The port NUMBER is not exclusive across address families: a v4 listener
    on 127.0.0.1:8890 and a v6 listener on [::1]:8890 can coexist. HookIP
    binds v4 only, so an app configured with the v6 loopback literal would
    reach somebody else's listener - the probe below therefore also reports
    the v6 twin's state instead of implying "nothing else is on this port".
  * Whoever owns the port can read the first bytes clients send, which for
    a proxy includes the destination hostname. That is inherent to any
    local proxy; what HookIP can do is never hand its own port number to a
    process it has not verified (see ``proxy_identity``).
"""
from __future__ import annotations

import socket

# Windows: SO_EXCLUSIVEADDRUSE (0xFFFFFFFB / -5) refuses a second bind.
# Every bind here uses it, exactly like Proxy._bind_listener: a plain bind
# with SO_REUSEADDR would let two processes share the port.
_EXCL = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)

# WinError codes worth naming on their own (they have different fixes)
_WSAEADDRINUSE = 10048          # something already listens
_WSAEACCES = 10013              # inside a reserved/excluded range, or policy
WSAEACCES_ERRNO = 13            # the same refusal surfaced as errno 13


def _socket(sock):
    s = socket.socket(sock, socket.SOCK_STREAM)
    if _EXCL is not None:
        try:
            s.setsockopt(socket.SOL_SOCKET, _EXCL, 1)
        except OSError:
            pass
    return s


def probe(port):
    """(ok, reason) for "can HookIP listen on 127.0.0.1:port right now?".

    ``reason`` is a user-facing sentence for the refusal, or "" when the
    port is free. The bind is exclusive and immediately released, so a
    True verdict means the very next exclusive bind (Start) succeeds
    unless something grabs the port in between.
    """
    try:
        p = int(port)
    except (TypeError, ValueError, OverflowError):
        return False, "not a number"
    if not (1 <= p <= 65535):
        return False, "outside 1-65535"
    s = _socket(socket.AF_INET)
    try:
        s.bind(("127.0.0.1", p))
        return True, ""
    except OSError as exc:
        return False, _explain(exc)
    finally:
        try:
            s.close()
        except OSError:
            pass


def _is_addr_in_use(exc):
    """True when a bind failed because another listener owns the port."""
    win = getattr(exc, "winerror", None)
    eno = getattr(exc, "errno", None)
    if win == _WSAEADDRINUSE or eno == _WSAEADDRINUSE:
        return True
    first = exc.args[:1]
    if first == (_WSAEADDRINUSE,):
        return True
    text = str(exc).lower()
    return "address already in use" in text or "only one usage" in text


def _explain(exc):
    """One sentence naming the CAUSE, not the exception."""
    win = getattr(exc, "winerror", None)
    eno = getattr(exc, "errno", None)
    if win == _WSAEACCES or eno == WSAEACCES_ERRNO or exc.args[:1] == (13,):
        return ("blocked by Windows (reserved port range or policy) - pick "
                "another port")
    if _is_addr_in_use(exc):
        return "in use by another program"
    return f"unusable ({exc})"


def squatter(port, listen=True):
    """True when something is already LISTENING on 127.0.0.1:port.

    Uses an exclusive bind as the oracle (a port somebody listens on
    refuses it), which avoids guessing from a connect attempt: connecting
    to a free port also "fails", just more slowly.
    """
    try:
        p = int(port)
    except (TypeError, ValueError, OverflowError):
        return False
    if not (1 <= p <= 65535):
        return False
    ok, _why = probe(p)
    if ok:
        return False
    s = _socket(socket.AF_INET)
    try:
        s.bind(("127.0.0.1", p))
        return False                # bindable again: the refusal was not a squatter
    except OSError as exc:
        # Reserved-port / policy refusals are not a listener.
        return _is_addr_in_use(exc)
    finally:
        try:
            s.close()
        except OSError:
            pass


def v6_listener(port):
    """True when something listens on [::1]:port (independent of our v4 bind).

    The port NUMBER is per address family on Windows, so the v6 loopback
    twin is a real, separate listener that a `[::1]:port` proxy setting
    would reach instead of HookIP.
    """
    try:
        p = int(port)
    except (TypeError, ValueError, OverflowError):
        return False
    if not (1 <= p <= 65535):
        return False
    try:
        s = _socket(socket.AF_INET6)
    except OSError:
        return False                 # IPv6 unavailable: no v6 listener
    try:
        s.bind(("::1", p))
        return False
    except OSError as exc:
        # An unavailable family or reserved port is NOT a listener; only
        # address-in-use means the v6 twin really is occupied.
        return _is_addr_in_use(exc)
    finally:
        try:
            s.close()
        except OSError:
            pass


def reserved_ranges():
    """TCP exclusion ranges Windows administers (one netsh call, ~50 ms).

    A port inside one of these refuses a bind with access-denied, which
    looks identical to "in use" to a naive probe. HookIP's own Start path
    already names that case; the Settings probe and "Find free" should
    never OFFER such a port in the first place.
    """
    import re
    import subprocess
    out = []
    try:
        proc = subprocess.run(
            ["netsh", "int", "ipv4", "show", "excludedportrange",
             "protocol=tcp"],
            capture_output=True, text=True, timeout=6,
            creationflags=0x08000000)
        text = (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.SubprocessError):
        return out
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+)\s+(\d+)\s*\*?\s*$", line)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            if 0 < lo <= hi <= 65535:
                out.append((lo, hi))
    return out


def in_reserved(port, ranges=None):
    """True when `port` falls inside a Windows-excluded range."""
    try:
        p = int(port)
    except (TypeError, ValueError, OverflowError):
        return False
    for lo, hi in (ranges if ranges is not None else reserved_ranges()):
        if lo <= p <= hi:
            return True
    return False


def first_free(lo, hi, prefer=None, ranges=None):
    """The first port in [lo, hi] that Start can really bind, or None.

    Reserved ranges are skipped up front: they refuse the bind with
    access-denied, which a plain socket probe reports as "no free port" for
    a range that was mostly free.

    ``prefer`` walks OUTWARD from that value (it and its neighbours first).
    The "Find free" button does NOT use it - that search returned the
    preferred port unchanged whenever it was free, which is the "I click it
    and nothing happens" report - so the button counts UP one port at a
    time instead and calls :func:`probe` directly.
    """
    try:
        a, b = int(lo), int(hi)
    except (TypeError, ValueError, OverflowError):
        return None
    if a > b:
        a, b = b, a
    skip = ranges if ranges is not None else reserved_ranges()

    def usable(p):
        if any(rlo <= p <= rhi for rlo, rhi in skip):
            return False
        ok, _why = probe(p)
        return ok

    if prefer is not None:
        try:
            start = int(prefer)
        except (TypeError, ValueError, OverflowError):
            start = a
        start = min(max(start, a), b)
        # outward from `prefer`: it first, then its neighbours
        for delta in range(0, b - a + 1):
            for p in (start + delta, start - delta):
                if a <= p <= b and usable(p):
                    return p
        return None
    for p in range(a, b + 1):
        if usable(p):
            return p
    return None
