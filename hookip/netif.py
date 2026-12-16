"""Active network link detection (Wi-Fi vs Ethernet vs VPN).

Why this exists: "is my traffic going over Wi-Fi or the cable?" changes
what a user should expect from HookIP (a Wi-Fi link can be the filtered
one, a cable bypasses it entirely). Windows exposes the ACTIVE route
target through GetBestInterface, and each adapter carries an IFTYPE.
Everything here is best-effort: any failure returns None, never raises.
"""
import ctypes
import sys

# IFTYPE values that matter (ipifcons.h)
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_IEEE80211 = 71          # Wi-Fi
IF_TYPE_TUNNEL = 131
IF_TYPE_PPP = 23
IF_TYPE_LOOPBACK = 24

# names Windows uses for virtual switches / VPN adapters that are also
# type 6 (Ethernet). They are NOT the physical cable.
_VIRTUAL_MARKERS = ("vethernet", "hyper-v", "vmware", "virtualbox",
                    "loopback", "tap-", "tun", "wireguard", "warp",
                    "tailscale", "zerotier", "openvpn", "vpn")


def _ift_value(if_index):
    """GetBestInterface on a public address -> the route Windows uses."""
    try:
        iphlp = ctypes.WinDLL("iphlpapi")
        dst = ctypes.c_uint32(int.from_bytes(bytes([8, 8, 8, 8]), "big"))
        if_index = ctypes.c_ulong(0)
        rc = iphlp.GetBestInterface(dst, ctypes.byref(if_index))
        if rc != 0:
            return 0
        return int(if_index.value)
    except Exception:      # noqa: BLE001 - detection only
        return 0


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
    """List of (index, iftype, friendly_name) for UP adapters."""
    out = []
    if sys.platform != "win32":
        return out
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


def _kind(iftype, name):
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
    return "Unknown", ""

