"""Active network link detection (Wi-Fi vs Ethernet vs VPN).

Why this exists: "is my traffic going over Wi-Fi or the cable?" changes
what a user should expect from HookIP (a Wi-Fi link can be the filtered
one, a cable bypasses it entirely). Windows exposes the ACTIVE route
target through GetBestInterface, and each adapter carries an IFTYPE.
Everything here is best-effort: any failure returns None, never raises.
"""
import ctypes
import sys
import threading

# IFTYPE values that matter (ipifcons.h)
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_IEEE80211 = 71          # Wi-Fi
IF_TYPE_TUNNEL = 131
IF_TYPE_PPP = 23
IF_TYPE_LOOPBACK = 24

# names Windows uses for virtual switches / VPN adapters that are also
# type 6 (Ethernet). They are NOT the physical cable.
_VIRTUAL_MARKERS = ("vethernet", "hyper-v", "vmware", "virtualbox",
                    "loopback", "tap-", "tun", "wireguard", "wintun",
                    "warp", "tailscale", "zerotier", "openvpn", "vpn")
# ONE LOCK FOR THE REUSED ADAPTER TABLE. The app's link probe and
# reach.classify() (a connection error path) can call active_link() from
# different threads; _adapters() walks a single shared scratch buffer, and
# two walkers corrupted each other's pointers. Re-entrant because
# _adapters() calls _aa_type().
_LOCK = threading.RLock()


_SA6 = None         # ctypes SOCKADDR_IN6 for GetBestInterfaceEx


def _sa6_type():
    """ctypes SOCKADDR_IN6 (28 bytes), defined once per process."""
    global _SA6
    with _LOCK:
        if _SA6 is None:
            class _SockaddrIn6(ctypes.Structure):
                _fields_ = [("sin6_family", ctypes.c_ushort),
                            ("sin6_port", ctypes.c_ushort),
                            ("sin6_flowinfo", ctypes.c_ulong),
                            ("sin6_addr", ctypes.c_ubyte * 16),
                            ("sin6_scope_id", ctypes.c_ulong)]
            _SA6 = _SockaddrIn6
        return _SA6


def _ift_value_v6():
    """GetBestInterfaceEx on a public IPv6 address -> route interface index.

    The IPv4-only lookup returned 0 on an IPv6-only network, so active_link()
    fell back to "first physical adapter" instead of the real default route."""
    try:
        import socket as _socket
        from ctypes import wintypes
        iphlp = ctypes.WinDLL("iphlpapi")
        best = getattr(iphlp, "GetBestInterfaceEx", None)
        if best is None:
            return 0
        best.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
        best.restype = wintypes.DWORD
        sa = _sa6_type()()
        sa.sin6_family = 23                # AF_INET6
        sa.sin6_port = 0
        sa.sin6_flowinfo = 0
        sa.sin6_scope_id = 0
        addr = _socket.inet_pton(_socket.AF_INET6, "2001:4860:4860::8888")
        ctypes.memmove(sa.sin6_addr, addr, 16)
        idx = wintypes.ULONG(0)
        if best(ctypes.byref(sa), ctypes.byref(idx)) != 0:
            return 0
        return int(idx.value)
    except Exception:      # noqa: BLE001 - detection only
        return 0


def _ift_value(_unused=0):
    """GetBestInterface (IPv4) / GetBestInterfaceEx (IPv6 fallback) on a
    public address -> the route interface index.

    (The argument is ignored; kept so old callers/tests can call it with
    the previous parameter.) Returns 0 when both APIs cannot answer."""
    try:
        from ctypes import wintypes
        iphlp = ctypes.WinDLL("iphlpapi")
        # TYPED CALL: without argtypes a pointer argument still works, but
        # the DWORD destination is a 32-bit network-order address by
        # contract - spell the signature so a wrong int size can never turn
        # into a garbage destination.
        best = iphlp.GetBestInterface
        best.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.ULONG)]
        best.restype = wintypes.DWORD
        dst = ctypes.c_uint32(int.from_bytes(bytes([8, 8, 8, 8]), "big"))
        if_index_value = wintypes.ULONG(0)
        rc = best(dst.value, ctypes.byref(if_index_value))
        if rc == 0 and if_index_value.value:
            return int(if_index_value.value)
    except Exception:      # noqa: BLE001 - detection only
        pass
    return _ift_value_v6()


_AA = None          # the IP_ADAPTER_ADDRESSESW structure, built once
_BUF = None         # the scratch IP_ADAPTER_ADDRESSESW buffer, sized once


def _buf(size=None):
    """The reusable adapter-table buffer (created on first use, then kept)."""
    global _BUF
    if _BUF is None or (size is not None and len(_BUF) < size):
        _BUF = ctypes.create_string_buffer(size or 16384)
    return _BUF


def _aa_type():
    """The adapter structure, defined ONCE per process.

    This used to be declared INSIDE `_adapters()`, so every call rebuilt a
    17-field ctypes.Structure - its PyCStructType, its 92 CField entries,
    the POINTER proxy and the field-offset layout - and never freed any of
    it. Measured with tracemalloc over 20 calls: +326 KiB in
    `ctypes.__init__`, +182 CField objects and a persistent class per
    call. The link probe runs on the UI thread every 15 s for the whole
    session, so it was both a leak (the object census grew at a steady
    ~800/min while the window sat idle) and needless work next to a
    ~1.9 ms API call. The definition is identical every time, so it
    belongs to the process, not to the call.
    """
    global _AA
    with _LOCK:
        if _AA is None:
            from ctypes import wintypes

            class _Adapter(ctypes.Structure):
                pass

            _Adapter._fields_ = [
                ("Length", wintypes.ULONG),
                ("IfIndex", wintypes.DWORD),
                ("Next", ctypes.POINTER(_Adapter)),
                ("AdapterName", ctypes.c_char_p),
                ("FirstUnicast", ctypes.c_void_p),
                ("FirstAnycast", ctypes.c_void_p),
                ("FirstMulticast", ctypes.c_void_p),
                ("FirstDns", ctypes.c_void_p),
                ("DnsSuffix", wintypes.LPWSTR),
                ("Description", wintypes.LPWSTR),
                ("FriendlyName", wintypes.LPWSTR),
                ("PhysAddr", ctypes.c_ubyte * 8),
                ("PhysAddrLen", wintypes.ULONG),
                ("Flags", wintypes.ULONG),
                ("Mtu", wintypes.ULONG),
                ("IfType", wintypes.ULONG),
                ("OperStatus", wintypes.ULONG),
            ]
            _Adapter.__name__ = "_AA"      # keep the old name in dumps
            _AA = _Adapter
        return _AA


def _adapters():
    """List of (index, iftype, friendly_name) for UP adapters.

    Serialized by _LOCK: the table is decoded out of ONE reused scratch
    buffer, so two concurrent callers would otherwise read each other's
    linked-list pointers."""
    out = []
    if sys.platform != "win32":
        return out
    with _LOCK:
        return _adapters_locked(out)


def _adapters_locked(out):
    try:
        from ctypes import wintypes

        _AA_ = _aa_type()
        # ONE REUSED SCRATCH BUFFER. The table is read and copied before the
        # next call, and a fresh 16 KiB create_string_buffer per probe was
        # the other half of the churn above.
        buf = _buf()
        iphlp = ctypes.WinDLL("iphlpapi")
        flags = 2 | 4 | 8      # skip anycast/multicast/dns
        size = wintypes.ULONG(len(buf))
        rc = iphlp.GetAdaptersAddresses(0, flags, None, buf,
                                         ctypes.byref(size))
        if rc != 0:
            # the table grew past the buffer: retry once at the size Windows
            # reports, exactly as before, instead of walking a stale buffer
            global _BUF
            _BUF = None
            buf = _buf(max(16384, size.value))
            size = wintypes.ULONG(len(buf))
            rc = iphlp.GetAdaptersAddresses(0, flags, None, buf,
                                             ctypes.byref(size))
        if rc != 0:
            return out
        p = ctypes.cast(buf, ctypes.POINTER(_AA_))
        while p:
            a = p.contents
            if a.OperStatus == 1:      # IfOperStatusUp
                out.append((int(a.IfIndex), int(a.IfType),
                            str(a.FriendlyName or "")))
            p = a.Next
    except Exception:      # noqa: BLE001 - detection only
        return out
    return out


def _kind_py(iftype, name):
    low = (name or "").lower()
    if iftype == IF_TYPE_LOOPBACK:
        return "Loopback"
    if any(m in low for m in _VIRTUAL_MARKERS):
        return "VPN"
    if iftype == IF_TYPE_IEEE80211:
        return "Wi-Fi"
    if iftype in (IF_TYPE_TUNNEL, IF_TYPE_PPP):
        return "VPN"
    if iftype == IF_TYPE_ETHERNET_CSMACD:
        return "Ethernet"
    return "Other"


def _kind(iftype, name):
    if isinstance(iftype, int) and (name is None or isinstance(name, str)):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.netif_kind(iftype, name or "")
                if got is not None:
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _kind_py(iftype, name)


def active_link():
    """(kind, name) for the interface Windows routes internet traffic on.

    Returns ("Unknown", "") when the API is unavailable. The BEST route
    adapter wins (so a full-tunnel VPN reports "VPN", a laptop on Wi-Fi
    reports "Wi-Fi" even while the cable is plugged into a dead switch).
    """
    adapters = _adapters()
    if not adapters:
        return "Unknown", ""
    idx = _ift_value(0)
    for a_idx, a_type, a_name in adapters:
        if a_idx == idx:
            return _kind(a_type, a_name), a_name
    # no route match: report the first non-loopback physical link
    for a_idx, a_type, a_name in adapters:
        k = _kind(a_type, a_name)
        if k in ("Ethernet", "Wi-Fi"):
            return k, a_name
    # only a tunnel/virtual adapter is up (or the route API failed on a
    # VPN-only machine): name it instead of claiming Unknown
    for a_idx, a_type, a_name in adapters:
        k = _kind(a_type, a_name)
        if k == "VPN":
            return k, a_name
    return "Unknown", ""

