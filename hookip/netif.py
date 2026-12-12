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


def _adapters():
    """List of (index, iftype, friendly_name) for UP adapters."""
    out = []
    if sys.platform != "win32":
        return out
    try:
        from ctypes import wintypes

        class _AA(ctypes.Structure):
            pass

        _AA._fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.POINTER(_AA)),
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

        iphlp = ctypes.WinDLL("iphlpapi")
        flags = 2 | 4 | 8      # skip anycast/multicast/dns
        size = wintypes.ULONG(16384)
        buf = None
        rc = -1
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value)
            rc = iphlp.GetAdaptersAddresses(0, flags, None, buf,
                                            ctypes.byref(size))
            if rc == 0:
                break
        if rc != 0 or buf is None:
            return out
        p = ctypes.cast(buf, ctypes.POINTER(_AA))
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

