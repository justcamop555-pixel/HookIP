"""VPN awareness for HookIP — pure stdlib (best effort, multi-VPN).

What is true and what is not:

- A FULL-TUNNEL VPN (e.g. Cloudflare WARP's normal mode) and HookIP
  coexist cleanly: HookIP is a local system proxy whose outbound traffic
  simply rides the tunnel. While such a VPN is up, all traffic is
  already encrypted end-to-end, so HookIP's SNI fragmentation and DoH
  add nothing — and the app says so instead of implying double
  protection.
- A PROXY-MODE VPN is different: WARP's proxy mode is SOCKS5, which
  HookIP cannot chain through (its upstream support speaks HTTP CONNECT
  only). The honest advice is to use the VPN's full-tunnel mode.
- A MESH VPN (Tailscale) is NOT a full tunnel by default: it routes
  only tailnet traffic, so ordinary internet traffic still benefits
  from HookIP. That is stated explicitly rather than lumped in with
  full-tunnel VPNs.
- A VPN that rewrites DNS or filters inside its tunnel limits HookIP
  the same way it limits everything else; that is stated, not hidden.

Detection is a REGISTRY, not a guess: each VPN is recognized by its
process image names, and — where a CLI exists — CONFIRMED by that CLI's
output before anything is claimed to be "up". Wordings observed from an
installed CLI are accepted; wordings that are only believed (e.g.
WarpProxy for WARP proxy mode, tailscale's stopped/self-line shapes)
are documented as such at the matching site, and ANY unrecognized
output yields "state unknown" (never a guess). All probes are best
effort: ANY failure (timeout, missing CLI, undecodable output) falls
back to a weaker-but-honest answer or to None, and the app behaves
exactly as before.

Honesty levels (the state dict's `connected` key):
  connected=True   confirmed up by the VPN's own CLI (or, for WARP,
                   `warp-cli status: Connected`)
  connected=False  confirmed installed and switched OFF — a neutral
                   state, NOT shown as an active VPN by the app
  connected=None   process seen running but the state could not be read
                   (no CLI / unrecognized output) — reported as
                   "<Name> running, state unknown"

Known-conflict note: presence-only detection can be triggered by an
idle GUI/daemon (an installed-but-idle app keeps its service running).
That is exactly why those states say "state unknown" and carry no
connected/disconnected claim — the pill tells the user a VPN APP is
running, nothing more.
"""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time

CREATE_NO_WINDOW = 0x08000000
# Use the Toolhelp snapshot instead of spawning tasklist every probe.
# Tests switch this off so their subprocess stub controls the image list.
_NATIVE_ENUM = True

_CACHE_OK = 300.0            # a CONFIDENT answer is trusted for 5 minutes
_CACHE_FAIL = 20.0           # a transient failure is retried quickly
_cache_lock = threading.Lock()
# (state, monotonic-at, ttl) — annotated so the Optional-tuple shape is
# declared, not inferred assignment-by-assignment
_cache: tuple[dict | None, float, float] | None = None
_last = None                 # most recent answer, however stale (peek)
_probe_lock = threading.Lock()   # ONE in-flight probe; others wait

# WARP's process names: the GUI app and the background service. The
# service runs whenever WARP is INSTALLED — presence alone never means
# connected (see _confirm_warp). (Image names are matched lowercased.)
_WARP_IMAGES = ("Cloudflare WARP.exe", "warp-svc.exe", "CloudflareWARP.exe")

# The registry. Order matters: when several VPNs are running, the first
# match wins (the app shows ONE pill). Confirmable consumer VPNs come
# first, presence-only ones last. Image names are LOWERCASE.
_VPNS = (
    {"kind": "cloudflare-warp", "name": "Cloudflare WARP",
     "images": _WARP_IMAGES, "confirm": "warp",
     # the WARP service runs whenever WARP is INSTALLED — presence
     # alone is not evidence of anything, so no presence-only fallback
     "presence_fallback": False},
    {"kind": "wireguard", "name": "WireGuard",
     "images": ("wireguard.exe",), "confirm": "wireguard"},
    {"kind": "mullvad", "name": "Mullvad VPN",
     "images": ("mullvadd.exe", "mullvad-daemon.exe", "mullvad vpn.exe",
                "mullvad.exe"),
     "confirm": "mullvad"},
    {"kind": "tailscale", "name": "Tailscale",
     "images": ("tailscaled.exe", "tailscale-ipn.exe", "tailscale.exe"),
     "confirm": "tailscale"},
    {"kind": "pia", "name": "Private Internet Access",
     "images": ("piactl.exe", "piad.exe", "pia-client.exe",
                "pia-service.exe"),
     "confirm": "pia"},
    # no usable CLI on Windows for these — presence-only, honest
    # "state unknown" answers
    {"kind": "nordvpn", "name": "NordVPN",
     "images": ("nordvpn.exe", "nordvpn-service.exe", "nordvpnd.exe",
                "nordvpnservice.exe")},
    {"kind": "protonvpn", "name": "Proton VPN",
     "images": ("protonvpn.exe", "protonvpn-service.exe",
                "protonvpnservice.exe")},
    {"kind": "expressvpn", "name": "ExpressVPN",
     "images": ("expressvpn.exe", "expressvpn-daemon.exe",
                "expressvpnd.exe", "expressvpnservice.exe")},
    {"kind": "surfshark", "name": "Surfshark",
     "images": ("surfshark.exe", "surfshark.service.exe")},
    # openvpn.exe runs only while a config is being used — decent
    # evidence of an active tunnel, but the state is still not read
    {"kind": "openvpn", "name": "OpenVPN",
     "images": ("openvpn.exe", "openvpn-gui.exe")},
)


def _native_tasklist_images():
    """Running image names via the Windows Toolhelp API, or None.

    tasklist /FO CSV /NH spawns a console process and costs ~0.5 s of
    CPU every VPN probe (once a minute). The Toolhelp snapshot is a few
    syscalls, needs no admin, and returns the same lowercased image
    names. Any failure returns None so the caller can fall back.
    """
    if not _NATIVE_ENUM or os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        TH32CS_SNAPPROCESS = 0x00000002

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD,
                                                 wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32NextW.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        invalid = wintypes.HANDLE(-1).value
        if not snap or snap == invalid:
            return None
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            names = set()
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                name = str(entry.szExeFile or "").strip().lower()
                if name:
                    names.add(name)
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
            return names
        finally:
            k32.CloseHandle(snap)
    except Exception:  # noqa: BLE001 — fall back to tasklist
        return None


def _tasklist_images():
    """Set of running image names (lowercased), or None on any failure.
    Native Toolhelp first (cheap); tasklist remains the fallback and
    the 8 s headroom/decoding guarantee."""
    native = _native_tasklist_images()
    if native is not None:
        return native
    try:
        out = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=8, errors="replace",
            creationflags=CREATE_NO_WINDOW)
        if out.returncode != 0:
            return None
        names = set()
        for line in (out.stdout or "").splitlines():
            if line.startswith('"'):
                names.add(line.split('"')[1].lower())
        return names
    except (subprocess.SubprocessError, OSError, ValueError):
        return None


def _cli_path(names, fallback_paths=()):
    """Resolve a CLI executable: PATH first, then well-known install
    paths. Returns the path or None. (Tests stub this function.)"""
    # LAZY import: shutil pulls fnmatch/bz2/lzma (~11 ms) — only the VPN
    # detection tick needs it, module import paid it on every start
    import shutil
    for n in names:
        try:
            p = shutil.which(n)
        except (OSError, ValueError):
            p = None
        if p:
            return p
    for p in fallback_paths:
        try:
            if p and os.path.exists(p):
                return p
        except OSError:
            continue
    return None


def _run_cli_text(argv, timeout=4):
    """Run a CLI and return its combined text, or None on any failure.
    The RETURN CODE is not enforced (tailscale status exits non-zero for
    some states while still printing the state) — wordings drive the
    verdicts; an EMPTY output with a non-zero exit is a failure."""
    try:
        out = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
            errors="replace", creationflags=CREATE_NO_WINDOW)
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    txt = (out.stdout or "") + "\n" + (out.stderr or "")
    if not txt.strip() and out.returncode not in (0, None):
        return None
    return txt


def _warp_cli():
    """Absolute path of warp-cli, or None.

    WARP does NOT put warp-cli on PATH - it lives in its install folder -
    so a bare ["warp-cli", "status"] raised FileNotFoundError, the confirm
    returned "unknown", and a CONNECTED WARP was never reported. That is
    the "installed and turned on, but HookIP says nothing" report: every
    other confirmation here already goes through _cli_path. The bare name
    stays in the list so a manual PATH entry still wins.
    """
    return _cli_path(("warp-cli",), (
        r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
        r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
        r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
    ))

def _warp_status():
    """'connected' | 'disconnected' | None (CLI missing / unknown output).

    Recognized wordings OBSERVED from the installed CLI: `warp-cli status`
    prints 'Status update: Connected' / 'Status update: Disconnected'
    (older builds: 'Status: Connected'). Both wordings are accepted;
    anything unrecognized returns None so we never claim a state we have
    not seen. An explicit 'Status: …' line is authoritative and checked
    FIRST (an error line merely MENTIONING 'disconnected' — 'the last
    session was disconnected unexpectedly' — used to overrule an actual
    'Status: Connected'); the bare word is only trusted when no status
    line exists, and always with word boundaries so a substring inside
    some URL or compound word cannot decide the verdict."""
    exe = _warp_cli()
    if exe is None:
        return None
    try:
        out = subprocess.run(
            [exe, "status"], capture_output=True, text=True,
            timeout=4, errors="replace", creationflags=CREATE_NO_WINDOW)
        txt = (out.stdout or "") + "\n" + (out.stderr or "")
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    low = txt.lower()
    if re.search(r"status(\s+update)?:\s*connected\b", low):
        return "connected"
    if re.search(r"status(\s+update)?:\s*disconnected\b", low):
        return "disconnected"
    # a status line that says SOMETHING ELSE (Connecting, Registering,
    # error codes) is authoritative in its own right: the old code fell
    # through to the bare-word check, so an error line merely MENTIONING
    # 'disconnected' ('the last session was disconnected unexpectedly')
    # turned a live 'Status: Connecting' into a claimed OFF — the exact
    # lie this function exists to prevent
    if re.search(r"status(\s+update)?:", low):
        return None
    if re.search(r"\bdisconnected\b", low):
        return "disconnected"
    return None


def _warp_mode():
    """'full' | 'proxy' | None. Best effort read of `warp-cli settings`.

    'Mode: WarpWithDnsOverHttps' is output OBSERVED from the installed
    CLI (full tunnel). The 'WarpProxy' marker for proxy mode is BELIEVED
    but not confirmed against a live proxy-mode session — an unrecognized
    output returns None and the caller gets the neutral 'mode could not
    be determined' explanation, never a guess stated as fact. The
    why_text for proxy mode says SOCKS5 — verify against Cloudflare's
    current documentation before relying on that detail."""
    exe = _warp_cli()
    if exe is None:
        return None
    try:
        out = subprocess.run(
            [exe, "settings"], capture_output=True, text=True,
            timeout=4, errors="replace", creationflags=CREATE_NO_WINDOW)
        if out.returncode != 0:
            return None
        txt = out.stdout or ""
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    if "WarpProxy" in txt:
        return "proxy"
    if "WarpWithDnsOverHttps" in txt or re.search(r"mode:\s*warp\b", txt,
                                                  re.IGNORECASE):
        return "full"
    return None


# ---- per-VPN confirmations -------------------------------------------
# Each returns (state_dict, confident); (None, confident) means "the
# state could not be read" — the caller falls back per the registry.

def _confirm_warp(spec):
    status = _warp_status()
    if status == "connected":
        mode = _warp_mode()
        detail = {"full": "full tunnel",
                  "proxy": "proxy mode (SOCKS5)",
                  None: "tunnel, mode unknown"}.get(mode)
        return {"kind": "cloudflare-warp", "name": spec["name"],
                "mode": mode, "detail": detail,
                "connected": True}, True
    if status == "disconnected":
        return {"kind": "cloudflare-warp", "name": spec["name"],
                "mode": "off", "detail": "installed, not connected",
                "connected": False}, True
    return None, False


def _confirm_wireguard(spec):
    """`wg show` lists active tunnels: 'interface: <name>' when one is
    up, EMPTY output (exit 0) when the GUI runs but no tunnel is active.
    OBSERVED wording; a non-empty unrecognized output stays unknown."""
    exe = _cli_path(("wg",), (r"C:\Program Files\WireGuard\wg.exe",))
    if exe is None:
        return None, False            # GUI may run without wg in PATH
    txt = _run_cli_text([exe, "show"])
    if txt is None:
        return None, False
    if "interface:" in txt.lower():
        return {"kind": "wireguard", "name": spec["name"], "mode": "full",
                "detail": "tunnel up, routes per its config",
                "connected": True}, True
    if not txt.strip():
        return {"kind": "wireguard", "name": spec["name"], "mode": "off",
                "detail": "installed, not connected",
                "connected": False}, True
    return None, False


def _confirm_mullvad(spec):
    """`mullvad status` prints 'Connected to ...' / 'Connecting to ...' /
    'Disconnected'. Word boundaries keep 'Connecting' from counting as
    connected and 'Disconnected' from counting as connected."""
    exe = _cli_path(("mullvad",),
                    (r"C:\Program Files\Mullvad VPN\resources\mullvad.exe",))
    if exe is None:
        return None, False
    txt = _run_cli_text([exe, "status"])
    if txt is None:
        return None, False
    low = txt.lower()
    if re.search(r"\bdisconnected\b", low):
        return {"kind": "mullvad", "name": spec["name"], "mode": "off",
                "detail": "installed, not connected",
                "connected": False}, True
    if re.search(r"\bconnected\b", low):
        return {"kind": "mullvad", "name": spec["name"], "mode": "full",
                "detail": "full tunnel", "connected": True}, True
    return None, False                # 'Connecting to ...' etc. — unknown


def _confirm_tailscale(spec):
    """`tailscale status`: a leading <IP> line is an ESTABLISHED tailnet
    node; 'Logged out' is off. BELIEVED shapes (documented, not
    verified against every version): the self line is first, and a
    stopped node shows 'offline' ON THE SELF LINE — 'offline' there
    counts as disconnected, never connected. Anything unrecognized
    stays unknown."""
    exe = _cli_path(("tailscale",),
                    (r"C:\Program Files\Tailscale\tailscale.exe",))
    if exe is None:
        return None, False
    txt = _run_cli_text([exe, "status"])
    if txt is None:
        return None, False
    low = txt.lower()
    if "logged out" in low:
        return {"kind": "tailscale", "name": spec["name"], "mode": "off",
                "detail": "installed, not connected",
                "connected": False}, True
    first = txt.strip().splitlines()
    if first and re.match(r"^\d+\.\d+\.\d+\.\d+\s", first[0]):
        # 'offline' is only trusted as a STANDALONE trailing token: a
        # hostname that merely CONTAINS 'offline' ("my-offline-box") used
        # to flip a CONNECTED tunnel into 'installed, not connected'
        if re.search(r"\boffline\s*$", first[0], re.IGNORECASE):
            return {"kind": "tailscale", "name": spec["name"],
                    "mode": "off", "detail": "installed, not connected",
                    "connected": False}, True
        return {"kind": "tailscale", "name": spec["name"], "mode": None,
                "detail": "connected, mesh routing",
                "connected": True}, True
    return None, False


def _confirm_pia(spec):
    """`piactl get connectionstate` prints exactly 'Connected' /
    'Disconnected' (or 'Still Connecting...' while establishing).
    OBSERVED wording of the PIA CLI."""
    exe = _cli_path(("piactl",),
                    (r"C:\Program Files\Private Internet Access\piactl.exe",))
    if exe is None:
        return None, False
    txt = _run_cli_text([exe, "get", "connectionstate"])
    if txt is None:
        return None, False
    s = txt.strip().lower()
    if s == "connected":
        return {"kind": "pia", "name": spec["name"], "mode": "full",
                "detail": "full tunnel", "connected": True}, True
    if s == "disconnected":
        return {"kind": "pia", "name": spec["name"], "mode": "off",
                "detail": "installed, not connected",
                "connected": False}, True
    return None, False


_CONFIRMS = {
    "cloudflare-warp": _confirm_warp,
    "wireguard": _confirm_wireguard,
    "mullvad": _confirm_mullvad,
    "tailscale": _confirm_tailscale,
    "pia": _confirm_pia,
}


# Branded network adapters: when a VPN's UI/daemon is ALWAYS running
# (NordVPN/Proton/ExpressVPN/Surfshark), process presence alone cannot
# tell a live tunnel from an idle app. `ipconfig /all` is one cheap
# pass; an adapter block with a usable IPv4 address means the tunnel
# interface is UP, a branded block with none means installed but idle.
# (169.254 APIPA media-disconnected addresses do not count.)
# ADAPTER-NAME VARIANTS MATTER: ipconfig shows the CONNECTION name, and
# WARP's is "CloudflareWARP" on most builds (no space) while its
# installer shows "Cloudflare WARP". Requiring the space made a CONNECTED
# WARP invisible whenever warp-cli could not be read - the exact "turned
# on but not detected" report.
_ADAPTER_MARKERS = {
    "cloudflare-warp": ("cloudflare warp", "cloudflarewarp"),
    "wireguard": ("wireguard",),
    "mullvad": ("mullvad",),
    "tailscale": ("tailscale",),
    "pia": ("private internet access", "tap-pia"),
    "nordvpn": ("nordlynx", "nordvpn"),
    "protonvpn": ("protonvpn", "proton vpn"),
    "expressvpn": ("expressvpn",),
    "surfshark": ("surfshark",),
    "openvpn": ("openvpn", "tap-windows"),
}


# VPN VENDORS WITH NO REGISTRY ENTRY: a tunnel adapter carries the vendor
# name, so an UP adapter with one of these keywords is a live tunnel even
# when the product is not in _VPNS at all. This is what "some users have a
# VPN HookIP did not detect" needed: the registry can never list every
# client (Windscribe, CyberGhost, IVPN, GlobalProtect, Zscaler, ...).
# ONLY A LAST RESORT: the registry + its confirmations run first, so a
# known VPN keeps its precise wording and this can never override it.
#
# THE CATCH-ALL MATTERS MORE THAN ANY ONE NAME. A VPN adapter is named by
# its vendor ("NordLynx", "Tailscale", "wintun"), and the one word every
# client uses for its own tunnel is "VPN" — either spelled out ("VPN
# connection", "VPN Tunnel", "VPN Client", "Corporate VPN") or hidden
# behind the RFC word for a tunnel interface, "WAN Miniport (IKEv2 |
# L2TP | PPTP | SSTP | IP)" — the built-in Windows VPN types, which exist
# ONLY while a VPN connection is installed. Tunnelbear, Mullvad's
# "Mullvad", Tailscale's "Tailscale" and the like are covered by the
# vendor names; these two cover the rest of the market.
_VENDOR_KEYWORDS = (
    # spelling-based: no registry entry needed, the adapter says it
    "vpn", "wan miniport",  # ...(IKEv2 | L2TP | PPTP | SSTP | IP | ...)
    # vendors that carry their own name on the adapter
    "windscribe", "cyberghost", "ivpn", "hide.me", "hideme", "astrill",
    "tunnelbear", "speedify", "ipvanish", "purevpn", "vyprvpn",
    "hotspot shield", "softether", "globalprotect", "anyconnect",
    "forticlient", "fortinet", "zscaler", "netbird", "twingate",
    "zerotier", "psiphon", "outline", "torguard", "airvpn",
    "perfect privacy", "azirevpn", "opera vpn", "surfeasy",
    "mullvad", "tailscale", "nordlynx", "protonvpn", "expressvpn",
    "surfshark", "wireguard", "openvpn", "private internet access",
    # USER-CHOSEN NAMES. Windows lets the user rename a VPN connection,
    # and the usual word is the generic one — covered above by "vpn" and
    # by the WAN Miniport types, which stay in the adapter's DESCRIPTION
    # whatever the connection is called.
)

# ADAPTERS THAT ARE NOT A TUNNEL, even though a keyword above matches
# them. "tap-" (TAP-Windows, used by OpenVPN) also matches "Microsoft
# Wi-Fi Direct Virtual Adapter", the "Microsoft Teredo"/ISATAP pseudo-
# adapters and Hyper-V's vethernet switch: none of those is a VPN, and a
# false "VPN connected" pill is worse than no pill (the user is told to
# expect the wrong thing while HookIP does the real work).
_NOT_A_TUNNEL = (
    "wi-fi direct", "wifi direct", "teredo", "isatap", "6to4",
    "vethernet", "hyper-v", "vmware", "virtualbox", "loopback",
)
# ...and adapters that are a CONNECTION but not a VPN: Windows' own
# dial-up and PPPoE entries share the "WAN Miniport" prefix with the VPN
# types (IKEv2/L2TP/PPTP/SSTP/IP), so the two non-tunnel types have to be
# named explicitly.
_NOT_A_VPN_ADAPTER = ("wan miniport (modem", "wan miniport (pppoe")


def _claims_vpn(header, body_text):
    """True when THIS adapter is a VPN tunnel, judged from its own header
    and block text.

    WHY NOT THE HEADER ALONE: a renamed connection ("Office") keeps its
    type only in the block's "Description ... : WAN Miniport (IKEv2)".
    WHY NOT THE WHOLE BLOCK: the body also names DEVICES that are not
    tunnels - "Hyper-V Virtual Ethernet Adapter" under "vEthernet
    (DockerVPN network)" (MEASURED: the switch was reported as a live VPN
    tunnel because a Docker network was called "vpn"). So the adapter
    family exclusions always win, and the free-text "vpn" token counts
    only in the adapter's own title, never inside a driver description.
    """
    if any(b in header for b in _NOT_A_TUNNEL):
        return False
    if header.startswith(("vethernet", "hyper-v", "vmware",
                          "virtualbox", "loopback")):
        return False
    if any(k in header for k in _VENDOR_KEYWORDS):
        return True
    if "wan miniport (" in body_text:
        kind = body_text.split("wan miniport (", 1)[1].split(")", 1)[0].strip()
        if kind in ("ikev2", "ip", "sstp", "l2tp", "pptp"):
            return True
    # MEASURED: WARP titles its adapter "Cloudflare WARP" with no vendor
    # keyword, so the live tunnel read "installed, not connected".
    if "cloudflare warp" in header or "cloudflarewarp" in header:
        return True
    return any(k in body_text for k in _VENDOR_KEYWORDS
               if k not in ("vpn", "wan miniport"))

# Detail lines of an ipconfig block that LOOK like an address but never
# prove a live tunnel: a leftover DNS server / gateway makes an idle
# adapter look connected (false pill and toast).
_NOT_AN_ADDRESS = (
    "dns servers", "default gateway", "subnet mask", "dhcp server",
    "subnet prefix", "connection-specific dns suffix",
)
# HOW A DISCONNECTED ADAPTER SAYS SO, in an ipconfig block. Windows prints
# one of these and NO address lines for an adapter that is down — so a
# branded adapter that still APPEARS after a crash (its tunnel instance
# was never deleted) used to be read as "tunnel up" from a stale block,
# or as "no evidence" and then dropped entirely.
_DOWN_LABELS = ("media state", "media disconnected",
                "disconnected", "hardware not present")


def _adapter_blocks(txt):
    """[(header_lower, block_lower_text)] for every adapter in ipconfig.

    ONE parser for every adapter question (tunnel up? installed?) so the
    two answers can never disagree about the same block. An adapter
    HEADER is a line at column 0 that ends with ':' — ipconfig puts a
    blank line between the header and its addresses, so blank lines are
    NOT separators; the next unindented line is.
    """
    out = []
    lines = (txt or "").splitlines()
    for i, line in enumerate(lines):
        if line[:1].isspace() or not line.rstrip().endswith(":"):
            continue
        body = []
        for nxt in lines[i + 1:i + 40]:
            if nxt.strip() and not nxt[:1].isspace():
                break
            body.append(nxt.lower())
        out.append((line.strip().rstrip(":").lower(), body))
    return out


def _block_up(body):
    """True when a block has a usable address, False when it says DOWN,
    None when the block proves neither (media state present, no address)."""
    if any(any(d in ln for d in _DOWN_LABELS) for ln in body):
        return False
    for ln in body:
        if any(label in ln for label in _NOT_AN_ADDRESS):
            continue
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ln):
            if ip == "0.0.0.0" or ip.startswith(("169.254.", "255.")):
                continue
            return True
        if "ipv6" in ln:
            # IPv6-only tunnels exist; link-local/loopback do not prove
            # a live tunnel.
            import ipaddress as _ipa
            for ip6 in re.findall(r"\b[0-9a-fA-F:]{2,}\b", ln):
                try:
                    a = _ipa.ip_address(ip6)
                except ValueError:
                    continue
                if a.is_link_local or a.is_loopback or a.is_unspecified:
                    continue
                return True
    return None


def _ipconfig_text():
    """One `ipconfig /all` pass, or "" when it cannot be read."""
    try:
        out = subprocess.run(
            ["ipconfig", "/all"], capture_output=True, text=True,
            timeout=6, errors="replace",
            creationflags=CREATE_NO_WINDOW)
    except (subprocess.SubprocessError, OSError, ValueError):
        return ""
    if out.returncode != 0:
        return ""
    return out.stdout or ""


def _adapter_name(header):
    """'ethernet adapter vpn corp:' -> 'Vpn Corp' (the connection name).

    THE TRAILING COLON IS PART OF THE HEADER SYNTAX, not of the name:
    ipconfig writes "<type> adapter <name>:" and the header kept that
    colon, so a pill read "◇ Ivpn: — not connected" (measured).
    """
    name = re.sub(r"^(?:.*?\s)?adapter\s+", "", header.strip()).strip()
    name = name.rstrip(":").strip()
    return (name or header.strip().rstrip(":")).title()


def _vendor_adapter_up(txt=None):
    """(display name, up_bool) of the FIRST adapter of a VPN, or None.

    `txt` is an ipconfig /all dump (one is read when omitted). Matches an
    adapter that NAMES a VPN — the word "vpn", a Windows WAN Miniport
    (IKEv2/L2TP/PPTP/SSTP/IP), or a vendor ("Mullvad", "Tailscale",
    "WireGuard", ...) — and returns the name even when the adapter says
    "Media disconnected", so a VPN that is INSTALLED but idle can be told
    apart from a machine with no VPN at all. Never raises.
    """
    if txt is None:
        txt = _ipconfig_text()
    if not txt.strip():
        return None
    fallback = None
    for header, body in _adapter_blocks(txt):
        # THE WHOLE BLOCK COUNTS, not just the header: a VPN connection
        # can be RENAMED to anything ("MyConnection", "Office"), and then
        # the only place its type survives is the block's own
        # "Description . . . : WAN Miniport (L2TP)" / "Comment" lines.
        # _claims_vpn keeps a DEVICE description (Hyper-V) from counting.
        body_text = " ".join(body)
        if not _claims_vpn(header, body_text):
            continue
        up = _block_up(body) is True
        # THE FIRST MATCH USED TO WIN, so an idle entry listed above a
        # live one ("Corporate Vpn" off, "Office" connected) reported
        # "installed, not connected" while a tunnel was up. Prefer a
        # live tunnel; keep the first idle one as the fallback.
        if up:
            return _adapter_name(header), True
        if fallback is None:
            fallback = (_adapter_name(header), False)
    return fallback


def _adapter_states(txt=None):
    """STATES:
    True  = the adapter is UP (address present) AND its name says VPN.
    False = it is down, or it carries a VPN vendor's adapter title.
    Absent = the adapter is not present at all."""
    if txt is None:
        txt = _ipconfig_text()
    if not txt.strip():
        return {}
    blocks = _adapter_blocks(txt)
    states = {}
    for kind, markers in _ADAPTER_MARKERS.items():
        found = False
        up = False
        for header, body in blocks:
            if not any(m in header for m in markers):
                continue
            if any(b in header for b in _NOT_A_TUNNEL):
                continue
            found = True
            if up:
                break
            # True = an address is present AND the block is evidence (a
            # switched-off "Ethernet" that happened to match a vendor
            # keyword must never read as a live tunnel); False (a "media
            # disconnected" block) counts as present-but-down, None as
            # no address seen - all three keep `found`, only a real
            # address with a VPN identity turns `up` on.
            # A REAL ADDRESS IS WHAT PROVES A LIVE TUNNEL. An earlier
            # attempt asked "does the body mention a VPN?" and measured
            # wrong twice: the live WARP block never says it (its title
            # does), and a Docker "vpn" name did.
            up = (_block_up(body) is True) and _claims_vpn(header, " ".join(body))
        if found:
            states[kind] = up
    return states

def _probe():
    """One detection round. Returns (state, confident):
    confident=True means detection produced a REAL answer; an EMPTY or
    unreadable process table is treated as a FAILURE (confident=False,
    20 s cache) — the code deliberately errs on the side of probing
    again soon rather than trusting a table it could not really read.
    The first CONFIRMED-UP registry entry wins; confirmable VPNs are
    confirmed by their CLI before any 'connected' claim, and a
    confirmation that cannot be read falls back to the registry's
    presence-only answer where presence alone means something.
    A confirmed-OFF VPN does NOT end the probe — another VPN may be up
    alongside it — it is only reported when nothing stronger was found.
    A confirmable VPN whose state is UNREADABLE is remembered and keeps
    the quick 20 s retry when nothing else answers."""
    names = _tasklist_images()
    if not names:
        return None, False            # tasklist failed — not confident
    off_answer = None                 # first confirmed-OFF state (fallback)
    weak = None                       # first presence-only 'state unknown'
    unresolved = False                # a present-but-unreadable CLI state
    adapters = None # lazy: one ipconfig pass, only if a weak case needs it
    vendor_txt = None                # the SAME pass, shared with the last
                                     # resort (a second spawn was waste)

    def _adapters():
        nonlocal adapters, vendor_txt
        if adapters is None:
            vendor_txt = _ipconfig_text()
            adapters = _adapter_states(vendor_txt)
        return adapters

    for spec in _VPNS:
        # images are matched lowercased against the lowercased table
        # (_WARP_IMAGES keeps its historical mixed-case spelling)
        if not any(img.lower() in names for img in spec["images"]):
            continue
        confirm = _CONFIRMS.get(spec["kind"]) if spec.get("confirm") else None
        if confirm is not None:
            state, _confident = confirm(spec)
            # _confident is deliberately unused HERE: the state dict alone
            # decides this registry-driven registry path's display
            if state is not None:
                if state.get("connected") is False:
                    # installed and switched OFF is NOT an active VPN:
                    # keep looking — WireGuard may be connected alongside
                    # an OFF WARP — and report the off state only when
                    # nothing stronger was found
                    if off_answer is None:
                        off_answer = state
                    continue
                return state, True
            # CLI missing/unreadable: the branded network adapter can
            # still tell a live tunnel from an idle daemon.
            ad = _adapters().get(spec["kind"])
            if ad is True:
                return {"kind": spec["kind"], "name": spec["name"],
                        "mode": None, "connected": True,
                        "detail": "tunnel interface up (adapter)"}, True
            if ad is False:
                if off_answer is None:
                    off_answer = {"kind": spec["kind"],
                                  "name": spec["name"], "mode": "off",
                                  "connected": False,
                                  "detail": "installed, not connected"}
                continue
            if not spec.get("presence_fallback", True):
                # e.g. WARP: the service runs whenever it is INSTALLED,
                # so presence alone proves nothing — do not guess, but
                # let other registry entries answer first; if nothing
                # does, (None, False) keeps the 20 s retry alive
                unresolved = True
                continue
        ad = _adapters().get(spec["kind"])
        if ad is True:
            return {"kind": spec["kind"], "name": spec["name"],
                    "mode": None, "connected": True,
                    "detail": "tunnel interface up (adapter)"}, True
        if ad is False:
            if off_answer is None:
                off_answer = {"kind": spec["kind"],
                              "name": spec["name"], "mode": "off",
                              "connected": False,
                              "detail": "installed, not connected"}
            continue
        if weak is None:
            weak = {"kind": spec["kind"], "name": spec["name"],
                    "mode": None, "connected": None,
                    "detail": f"{spec['name']} running, state unknown"}
        # a presence-only answer NEVER ends the probe (a CONFIRMED-UP
        # entry later in the registry used to be hidden behind it: a
        # CLI-less WireGuard GUI running alongside a connected Mullvad
        # reported 'WireGuard, state unknown' and never looked at
        # Mullvad). Keep scanning; the weak answer is returned only when
        # nothing stronger was found.
        continue
    if weak is not None:
        return weak, True             # unknown beats confirmed-off: a VPN
                                      # MIGHT be up — never say 'off' while
                                      # something is unreadable
    if off_answer is not None:
        return off_answer, True
    # LAST RESORT - an UNREGISTERED VPN: its adapter names one. The
    # registry can never list every client, and "no VPN detected" while a
    # tunnel interface is live was the report from those users.
    #
    # AN INSTALLED, IDLE VPN IS AN ANSWER TOO. A VPN adapter that says
    # "Media disconnected" means the product is INSTALLED with no tunnel
    # up — that is a real, honest fact, and the Diagnostics tab and the
    # "already have one of those?" question need it. Reporting it as
    # 'off' never shows a pill (the app hides a mode=='off' state).
    vendor = _vendor_adapter_up(vendor_txt)
    if vendor is not None:
        name, up = vendor
        if up:
            return {"kind": "vendor-adapter", "name": name, "mode": None,
                    "detail": "tunnel interface up (vendor adapter)",
                    "connected": True}, True
        # THE NAME IS THE CONNECTION'S NAME, which for an unregistered
        # vendor is usually the generic wording ("Corporate Vpn"). Naming
        # a product there would be an invention.
        return {"kind": "vendor-adapter", "name": "VPN", "mode": "off",
                "detail": "installed, tunnel not connected",
                "connected": False}, True
    return None, not unresolved       # nothing in the registry answered


def detect(force=False):
    """Best-effort VPN detection.

    Returns None (nothing detected / detection failed / state unknown)
    or a dict: kind, name, mode ("full" | "proxy" | "off" | None),
    detail, connected (True confirmed up / False confirmed off /
    None state unknown). NOTE: a dict does NOT always mean a VPN is
    ACTIVE — mode "off" is installed-but-disconnected and connected
    None is "running, state unknown"; callers must gate on mode /
    connected (the app's pill, toast and diagnostics all do).
    Caching: a confident 'no VPN' answer is trusted for 5 minutes; a
    connected/off/unknown answer only 60 s (installing, connecting and
    disconnecting are quick user actions the UI must notice); a failed
    probe 20 s. Concurrent callers share ONE in-flight probe instead of
    each spawning their own tasklist. The returned dict is a COPY —
    callers may not mutate the shared cache entry."""
    global _cache, _last
    if force:
        with _cache_lock:
            _cache = None
    with _cache_lock:
        if _cache is not None:
            state, at, ttl = _cache
            if time.monotonic() - at < ttl:
                return dict(state) if state else None
    with _probe_lock:                 # first caller probes, others wait
        with _cache_lock:             # the waiter may now find it fresh
            if _cache is not None:
                state, at, ttl = _cache
                if time.monotonic() - at < ttl:
                    return dict(state) if state else None
        state, confident = _probe()
        if confident and state is None:
            ttl = _CACHE_OK           # no VPN: stable for 5 min
        elif confident:
            ttl = 60.0                # connected/off/unknown: user can flip it fast
        else:
            ttl = _CACHE_FAIL
        with _cache_lock:
            _cache = (state, time.monotonic(), ttl)
            _last = state
    return dict(state) if state else None


def peek():
    """The most recent detection result WITHOUT probing (never blocks,
    never spawns a process). None when nothing has been detected yet.
    Used where a synchronous probe would be unacceptable (UI thread).
    CAUTION: the result can be arbitrarily OLD (no expiry is applied) —
    treat it as a hint, never as the current state. Returns a COPY: the
    old version handed out the SHARED cache dict, so any caller that
    mutated the result silently corrupted the cache for everyone."""
    return dict(_last) if _last else None


# ---- installed-but-not-running detection ------------------------------
# Process presence (detect()) can only see RUNNING apps: a VPN whose
# GUI is closed and whose service is stopped is INVISIBLE to it — yet
# "do I already have one of those?" is exactly what the user needs to
# know before installing a second VPN. installed() answers from the
# registry instead: uninstall entries and the service registry key (a
# service is registered whenever it is INSTALLED, running or not).
_INSTALL_MARKERS = (
    ("cloudflare-warp", "Cloudflare WARP",
     ("cloudflare warp", "cloudflarewarp", "warp-svc")),
    ("wireguard", "WireGuard", ("wireguard",)),
    ("mullvad", "Mullvad VPN", ("mullvad",)),
    ("tailscale", "Tailscale", ("tailscale",)),
    ("pia", "Private Internet Access", ("private internet access",)),
    ("nordvpn", "NordVPN", ("nordvpn",)),
    ("protonvpn", "Proton VPN", ("proton vpn", "protonvpn")),
    ("expressvpn", "ExpressVPN", ("expressvpn",)),
    ("surfshark", "Surfshark", ("surfshark",)),
    ("openvpn", "OpenVPN", ("openvpn",)),
    # THE VENDORS THE ADAPTER SCAN ALREADY KNOWS BY NAME. 'installed'
    # and 'detect' must never disagree: with these missing, a machine
    # whose Zapya-style vendor tunnel was caught by detect() was still
    # told "none was found installed" in the same Diagnostics report.
    ("windscribe", "Windscribe", ("windscribe",)),
    ("cyberghost", "CyberGhost", ("cyberghost",)),
    ("ivpn", "IVPN", ("ivpn",)),
    ("astrill", "Astrill", ("astrill",)),
    ("tunnelbear", "TunnelBear", ("tunnelbear",)),
    ("speedify", "Speedify", ("speedify",)),
    ("ipvanish", "IPVanish", ("ipvanish",)),
    ("torguard", "TorGuard", ("torguard",)),
    ("airvpn", "AirVPN", ("airvpn",)),
    ("globalprotect", "GlobalProtect", ("globalprotect", "pancfgp")),
    ("anyconnect", "Cisco Secure Client", ("anyconnect", "cisco secure")),
    ("forticlient", "FortiClient", ("forticlient", "fortinet")),
    ("zscaler", "Zscaler", ("zscaler",)),
    ("netbird", "NetBird", ("netbird",)),
    ("twingate", "Twingate", ("twingate",)),
    ("zerotier", "ZeroTier", ("zerotier",)),
    # WINDOWS' OWN VPN. The built-in client lives in
    # 'HKLM\\...\\Services\\RasMan' (the Remote Access Connection
    # Manager) and its connection profiles under 'HKLM\\...\\Services\\
    # RasMan\\Profiles' — no uninstall entry and no third-party service,
    # so a user with a corporate VPN set up in Windows Settings was told
    # "none was found installed". WAN Miniport adapters (see
    # _VENDOR_KEYWORDS) are the other half of the same evidence.
    ("windows-vpn", "Windows VPN (built-in)", ("rasman",)),
)

_INSTALL_UNINSTALL_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
)
_INSTALL_SERVICES_KEY = (
    r"SYSTEM\CurrentControlSet\Services")

_installed_cache_lock = threading.Lock()
# (names_tuple, monotonic-at) — annotated so the Optional-tuple shape is
# declared, not inferred assignment-by-assignment
_installed_cache: tuple[tuple[str, ...], float] | None = None
_INSTALLED_TTL = 600.0             # installs/uninstalls are rare: 10 min


def _registry_strings():
    """(uninstall_displaynames_lower, service_key_names_lower, vpn_profiles)
    — ONE pass over the registry. The first draft enumerated the whole
    Services key (~600 subkeys) once PER VPN — 60 enumerations for 10
    markers; this reads everything twice per hive and every match happens
    in memory. `vpn_profiles` is the count of WINDOWS VPN connections the
    user set up (Windows' own phonebooks — see _vpn_phonebook_entries),
    which have no uninstall entry at all. Enumeration only: no value read
    can raise on odd entries; every OSError is a skip."""
    try:
        import winreg
    except ImportError:
        return set(), set(), 0
    displaynames, services = set(), set()
    profiles = 0
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for base in _INSTALL_UNINSTALL_KEYS:
            try:
                with winreg.OpenKey(hive, base) as bk:
                    for i in range(winreg.QueryInfoKey(bk)[0]):
                        try:
                            sub = winreg.OpenKey(bk, winreg.EnumKey(bk, i))
                        except OSError:
                            continue
                        with sub:
                            try:
                                dn = winreg.QueryValueEx(sub, "DisplayName")[0]
                            except OSError:
                                continue
                            displaynames.add(str(dn).lower())
            except OSError:
                continue            # uninstall base unreadable on this hive
        try:
            with winreg.OpenKey(hive, _INSTALL_SERVICES_KEY) as sk:
                for i in range(winreg.QueryInfoKey(sk)[0]):
                    try:
                        services.add(winreg.EnumKey(sk, i).lower())
                    except OSError:
                        continue
        except OSError:
            continue
        # WINDOWS' OWN VPN CONNECTIONS. The built-in client stores its
        # phonebooks in plain .pbk files (rasphone/rasdial read them), not
        # in the registry: a machine with a corporate VPN set up in
        # Settings has an entry here and NO uninstall entry at all.
        profiles += _vpn_phonebook_entries()
    return displaynames, services, profiles


# Phonebooks Windows keeps VPN connections in: the user's own (per-user
# profiles), the all-users one, and the OLD-format copy Windows copied
# connections into on upgrade. %APPDATA%/%PROGRAMDATA% are expanded HERE
# so tests can point them anywhere.
_INSTALL_PBK_DIRS = (
    (r"%APPDATA%\Microsoft\Network\Connections\Pbk", r"%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk"),
    (r"%PROGRAMDATA%\Microsoft\Network\Connections\Pbk", r"%PROGRAMDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk"),
    (r"%APPDATA%\Microsoft\Network\Connections\Pbk", r"%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk.old"),
)


def _vpn_phonebook_entries():
    """How many VPN connections Windows' own client has configured.

    A .pbk file is an INI-style list of connections; `rasdial` on a
    machine with none prints "No connections". A section is a VPN when
    its keys say so — "VPN=", or a type of 2 (VPN) / 5 (VpnStrategy) —
    so an old dial-up or PPPoE entry is not counted as a VPN. Best
    effort: an unreadable or missing phonebook is simply zero.
    """
    count = 0
    seen = set()
    for folder, _name in _INSTALL_PBK_DIRS:
        try:
            base = os.path.expandvars(folder)
            if not base or "%" in base or not os.path.isdir(base):
                continue
            names = [n for n in os.listdir(base) if n.lower().endswith(".pbk")]
        except OSError:
            continue
        for n in names:
            path = os.path.join(base, n)
            try:
                if path in seen or os.path.getsize(path) > 4 * 1024 * 1024:
                    continue
                seen.add(path)
                with open(path, encoding="utf-8", errors="replace") as f:
                    count += _pbk_vpn_sections(f.read())
            except OSError:
                continue
    return count


def _pbk_vpn_sections(text):
    """Number of VPN entries in one phonebook's text."""
    blocks, cur = [], None
    for line in (text or "").splitlines():
        if line.startswith("[") and line.rstrip().endswith("]"):
            cur = []
            blocks.append(cur)
            continue
        if cur is not None:
            cur.append(line)
    n = 0
    for body in blocks:
        keys = {}
        for line in body:
            k, sep, v = line.partition("=")
            if sep:
                keys[k.strip().lower()] = v.strip()
        # A SECTION WITHOUT ITS OWN TYPE KEYS IS NOT A VPN: a VPN entry
        # always records its type (VPN=1) or the VpnStrategy key; a plain
        # "[phonebook]" header or a dial-up section does not.
        if keys.get("vpn", "").strip() in ("1", "true", "yes") or \
                "vpnstrategy" in keys:
            n += 1
    return n


def installed(force=False):
    """Names of VPN apps INSTALLED on this machine, running or not.

    Detection is registry-based (uninstall entries + service keys) and
    deliberately INDEPENDENT of process presence: a VPN whose window is
    closed and whose service is stopped is invisible to detect() but
    still installed. Best effort: any registry read failure skips that
    key, and an unreadable registry answers [] — never raises. Cached
    for 10 minutes (installs and uninstalls are rare); force=True
    re-reads. The PIA marker is 'pia-' (with the dash) to keep 'pia'
    from matching unrelated words (e.g. 'Olympia', 'thailand').

    THREE SOURCES, one answer: uninstall DisplayNames, VPN service keys,
    and Windows' own VPN profiles (RasMan; the built-in client has no
    uninstall entry). Every name is checked against the SAME
    _INSTALL_MARKERS as detect()'s vendors, so the Diagnostics tab can
    never say "running: Windscribe" and "installed: none" at once."""
    global _installed_cache
    with _installed_cache_lock:
        if not force and _installed_cache is not None:
            names, at = _installed_cache
            if time.monotonic() - at < _INSTALLED_TTL:
                return list(names)
    found = []
    profiles = 0
    try:
        displaynames, service_names, profiles = _registry_strings()
    except Exception:                  # noqa: BLE001 — best effort, never raise
        displaynames, service_names, profiles = set(), set(), 0
    for kind, display, markers in _INSTALL_MARKERS:
        if kind == "windows-vpn":
            # WINDOWS' BUILT-IN VPN: evidence is a RasMan SERVICE (always
            # present) plus a user/third-party PROFILE, never the service
            # alone, and never a third-party client (those carry a
            # product name above, and reporting Windows VPN for a
            # NordVPN install would be wrong).
            hit = profiles > 0
        else:
            hit = any(m in dn for dn in displaynames for m in markers)
            if not hit:
                hit = any(m in sn for sn in service_names for m in markers)
        if kind == "pia":
            # EXACT service names: the old 'pia-' marker also matched
            # unrelated DisplayNames such as 'Olympia-…' (substring),
            # reporting PIA as installed on machines without it.
            hit = hit or any(s in service_names
                             for s in ("pia", "pia-service", "piaservice"))
        if hit:
            found.append(display)
    with _installed_cache_lock:
        _installed_cache = (tuple(found), time.monotonic())
    return found


def transition_note(prev, cur):
    """What changed between two detect() states, for the watcher to
    toast. PURE (no Tk, no processes) so the transition rules are
    testable. prev/cur are detect() dicts or None. Returns
    (log_level, title, body) or None when there is nothing worth saying.

    Rules:
    - the FIRST observation is the baseline, never an event (the Start
      toast already mentions an active VPN; a toast at boot would be
      the app telling the user what they already know)
    - VPN ON  -> OFF: HookIP is doing the real work again — worth a
      toast (the pill HIDES for an off VPN, so without this the user
      would see the VPN pill just disappear with no explanation)
    - VPN OFF/absent -> ON: the advice changes with the mode — say it
    - unknown-state flapping (connected=None) changes NOTHING (the
      pill text already covers it); only LOG it at debug level"""
    def _on(st):
        return bool(st) and st.get("connected") is True

    if prev is None:
        return None                     # first observation = the baseline:
                                        # NOT an event (at startup the Start
                                        # toast already mentions an active
                                        # VPN — a second toast would repeat
                                        # what the user already knows)
    prev_on, cur_on = _on(prev), _on(cur)
    if prev_on and not cur_on:
        name = (prev.get("name") or prev.get("kind") or "the VPN")
        return ("ok", f"{name} disconnected",
                f"{name} is no longer connected — HookIP's SNI "
                "fragmentation and DoH are doing the real work again.")
    if cur_on and not prev_on:
        name = (cur.get("name") or cur.get("kind") or "a VPN")
        body = why_text(cur)
        return ("info", f"{name} connected", body)
    # both connected but a DIFFERENT VPN: the user switched tools — the
    # pill text updates anyway, but 'X -> Y' is real information (a
    # WARP-for-Mullvad swap changes the mode and the advice)
    if prev_on and cur_on and (prev.get("kind") or prev.get("name")) != \
            (cur.get("kind") or cur.get("name")):
        old = prev.get("name") or prev.get("kind") or "one VPN"
        new = cur.get("name") or cur.get("kind") or "another VPN"
        return ("info", f"{new} connected",
                f"Switched from {old} to {new}. " + why_text(cur))
    return None


_WHY_CONNECTED_OVERRIDE = {
    "wireguard":
        "WireGuard encrypts exactly the routes its tunnel configuration "
        "allows — with the usual 0.0.0.0/0 config that is ALL traffic, "
        "so HookIP's SNI fragmentation and DoH add nothing while it is "
        "up. HookIP still works (and still protects the moment the VPN "
        "is off).",
    "tailscale":
        "Tailscale is a MESH VPN: by default it routes only tailnet "
        "traffic, so ordinary internet traffic still benefits from "
        "HookIP's SNI fragmentation and DoH. With an exit node enabled "
        "it becomes a full tunnel (traffic already encrypted end-to-end "
        "— HookIP adds nothing while it is up). HookIP still works "
        "either way.",
}


def why_text(state):
    """The honest WHY a user should see. Every state gets its own text —
    an unknown or unconfirmed state NEVER receives the full-tunnel
    explanation, because that could state something false.
    `mode == 'off'` means INSTALLED BUT NOT CONNECTED, which the state
    dict itself says (detail: "installed, ...") — so the text is chosen
    from that detail rather than from the kind, and the idle pill can
    reuse it verbatim."""
    if not state:
        return ""
    kind = state.get("kind")
    mode = state.get("mode")
    name = state.get("name") or str(kind or "VPN")
    connected = state.get("connected")
    if mode == "off":
        # A VENDOR ADAPTER (or any presence-only answer) says "installed,
        # tunnel not connected": the app is known to be there but HookIP
        # never read its state, so do not claim more than that.
        if "tunnel" in str(state.get("detail") or "").lower():
            return (f"{name} is installed on this machine and its tunnel "
                    "is NOT connected — HookIP's SNI fragmentation and DoH "
                    "are doing the real work right now.")
        return (f"{name} is installed but NOT connected — HookIP's SNI "
                "fragmentation and DoH are doing the real work right "
                "now.")
    if kind in _WHY_CONNECTED_OVERRIDE and connected:
        return _WHY_CONNECTED_OVERRIDE[kind]
    if mode == "proxy":
        return ("The VPN is in SOCKS5 proxy mode. HookIP can only chain "
                "through HTTP proxies, so it cannot ride this VPN — use "
                "the VPN's full-tunnel mode for whole-device coverage, "
                "or run HookIP on its own.")
    if mode is None:
        if connected:
            return ("The VPN is connected but its mode could not be "
                    "determined. HookIP still works; what the VPN does "
                    "to your traffic is between you and the VPN app.")
        return (f"{name} is running on this machine, but HookIP could "
                "not read whether a tunnel is up. If its full-tunnel "
                "mode is on, all traffic is already encrypted "
                "end-to-end and HookIP's SNI fragmentation and DoH add "
                "nothing while that lasts; otherwise HookIP is doing "
                "the real work. HookIP keeps working either way.")
    return ("All traffic is already encrypted end-to-end by the VPN, so "
            "HookIP's SNI fragmentation and DoH add nothing while it is "
            "up. HookIP still works (and still protects the moment the "
            "VPN is off); the VPN's own filtering still applies on top.")