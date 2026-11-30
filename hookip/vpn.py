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
import shutil
import subprocess
import threading
import time

CREATE_NO_WINDOW = 0x08000000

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
     "images": ("piactl.exe", "piad.exe", "pia-client.exe"),
     "confirm": "pia"},
    # no usable CLI on Windows for these — presence-only, honest
    # "state unknown" answers
    {"kind": "nordvpn", "name": "NordVPN",
     "images": ("nordvpn.exe", "nordvpn-service.exe", "nordvpnd.exe")},
    {"kind": "protonvpn", "name": "Proton VPN",
     "images": ("protonvpn.exe", "protonvpn-service.exe")},
    {"kind": "expressvpn", "name": "ExpressVPN",
     "images": ("expressvpn.exe", "expressvpn-daemon.exe")},
    {"kind": "surfshark", "name": "Surfshark",
     "images": ("surfshark.exe", "surfshark.service.exe")},
    # openvpn.exe runs only while a config is being used — decent
    # evidence of an active tunnel, but the state is still not read
    {"kind": "openvpn", "name": "OpenVPN",
     "images": ("openvpn.exe", "openvpn-gui.exe")},
)


def _tasklist_images():
    """Set of running image names (lowercased), or None on any failure.
    tasklist with 8 s of headroom; decoding never raises (errors=replace)."""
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
    try:
        out = subprocess.run(
            ["warp-cli", "status"], capture_output=True, text=True,
            timeout=4, errors="replace", creationflags=CREATE_NO_WINDOW)
        txt = (out.stdout or "") + "\n" + (out.stderr or "")
    except (subprocess.SubprocessError, OSError, ValueError):
        return None
    low = txt.lower()
    if re.search(r"status(\s+update)?:\s*connected\b", low):
        return "connected"
    if re.search(r"status(\s+update)?:\s*disconnected\b", low):
        return "disconnected"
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
    try:
        out = subprocess.run(
            ["warp-cli", "settings"], capture_output=True, text=True,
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
    for spec in _VPNS:
        # images are matched lowercased against the lowercased table
        # (_WARP_IMAGES keeps its historical mixed-case spelling)
        if not any(img.lower() in names for img in spec["images"]):
            continue
        confirm = _CONFIRMS.get(spec["kind"]) if spec.get("confirm") else None
        if confirm is not None:
            state, confident = confirm(spec)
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
            if not spec.get("presence_fallback", True):
                # e.g. WARP: the service runs whenever it is INSTALLED,
                # so presence alone proves nothing — do not guess, but
                # let other registry entries answer first; if nothing
                # does, (None, False) keeps the 20 s retry alive
                unresolved = True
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
    explanation, because that could state something false."""
    if not state:
        return ""
    kind = state.get("kind")
    mode = state.get("mode")
    name = state.get("name") or str(kind or "VPN")
    connected = state.get("connected")
    if mode == "off":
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
