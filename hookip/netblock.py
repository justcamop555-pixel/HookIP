"""Is the NETWORK (not this PC, not HookIP) stopping us - and how?

WHY THIS EXISTS. Users said HookIP "did not detect that a firewall or the
system network blocked exactly this app". The app could already tell
"connected" from "refused"; what it could NOT say is the handful of states
a school, office or hotel network puts a machine in, where the adapter is
up and an IP exists but nothing is allowed out.

WHAT IS MEASURED (standard user, none of it needs admin - rule 7):
  - `GetNetworkConnectivityHint` ........ ~0.03 ms (Windows 10 2004+):
    the aggregate level/cost hint the taskbar network icon uses.
    InternetAccess (3) -> FINE and ConstrainedInternetAccess (4) ->
    CAPTIVE are answered without spawning anything. Older Windows (or
    any failure) falls back to the two probes below.
  - `netsh wlan show interfaces` ........ ~100 ms: SSID, State,
    "Radio status: ... Software Off" (airplane mode is Software Off).
    The WLAN API is NOT used: since the fall-2024 privacy change
    WlanQueryInterface returns ERROR_ACCESS_DENIED without location
    consent (and would show a permission prompt); netsh is exempt.
  - `Get-NetConnectionProfile` ........... ~1 s: InterfaceAlias,
    NetworkCategory (0 Public / 1 Private / 2 Domain), and per-family
    connectivity on Windows' REAL 0..4 scale: 0 Disconnected,
    1 NoTraffic, 2 Subnet, 3 LocalNetwork, 4 Internet. Only 4 is
    internet access; 3 is "connected, no internet" (LocalNetwork).
  - `InternetGetConnectedState` .......... useless here: it answered True
    with flags=18 while the Wi-Fi radio reported "Software Off", so it
    tests SQM/proxy policy, not reachability. Deliberately NOT used.
  - HNetCfg.NetworkListManager COM is NOT REGISTERED on this machine
    (0x80040154), so the NLM API is not a dependency.
  - `NotifyNetworkConnectivityHintChange` / `NotifyIpInterfaceChange` /
    `NotifyRouteChange2` (NetworkChangeWatcher below) wake the app's
    watcher the moment Windows reports a change instead of waiting for
    the 15 s poll; cancellation always happens from another thread
    (documented deadlock rule), never inside a callback. The route
    notification catches VPN connect/disconnect that changes the default
    route without bringing an interface up or down.

A previous round already added reach.classify() for the TRANSPORT failure.
This module answers the layer ABOVE it: before blaming a firewall rule,
ask whether the network itself is a captive portal, marked "no internet",
or turned off.
"""
import json
import os
import subprocess
import threading
import time

CREATE_NO_WINDOW = 0x08000000

# ---- verdicts ----------------------------------------------------------
FINE = "fine"                 # the network looks usable
NO_INTERNET = "no_internet"   # adapter up, but Windows says no internet
CAPTIVE = "captive"           # Windows redirected us to a sign-in page
RADIO_OFF = "radio_off"       # airplane mode / Wi-Fi switched off
NO_LINK = "no_link"           # no adapter carries a default route
UNKNOWN = "unknown"

_LOCK = threading.Lock()
_CACHE = {"at": 0.0, "value": None}
_TTL = 60.0     # cheap enough to re-read every minute, not every tick
_LAST = {"at": 0.0}   # throttle for hot paths (the status bar tick)
_GEN = 0        # bumped by invalidate(); stale probes must not repopulate

# Get-NetConnectionProfile connectivity scale (live enum values).
_CONN_INTERNET = 4        # Internet
_CONN_LOCAL_NETWORK = 3   # LocalNetwork ("connected, no internet")

# NL_NETWORK_CONNECTIVITY_LEVEL_HINT (nldef.h, Windows 10 2004+).
_HINT_INTERNET = 3        # InternetAccess
_HINT_CONSTRAINED = 4     # ConstrainedInternetAccess (captive portal)
_HINT_TYPE = None         # ctypes NL_NETWORK_CONNECTIVITY_HINT, built once


def _hint_type():
    """The 12-byte NL_NETWORK_CONNECTIVITY_HINT, defined ONCE per process."""
    global _HINT_TYPE
    if _HINT_TYPE is None:
        import ctypes

        class _NLHint(ctypes.Structure):
            _fields_ = [
                ("ConnectivityLevel", ctypes.c_int),
                ("ConnectivityCost", ctypes.c_int),
                ("ApproachingDataLimit", ctypes.c_ubyte),
                ("OverDataLimit", ctypes.c_ubyte),
                ("Roaming", ctypes.c_ubyte),
            ]

        _HINT_TYPE = _NLHint
    return _HINT_TYPE


def _read_hint():
    """The OS aggregate connectivity hint, or None.

    GetNetworkConnectivityHint (iphlpapi, Windows 10 2004+) returns the
    same level/cost hint the taskbar network icon uses. Standard user,
    local call, measured ~0.03 ms against ~1 s for the PowerShell pair.
    Returns None on older Windows or any failure so the detailed probe
    below stays the fallback."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        import ctypes.wintypes as wt
        iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
        fn = getattr(iphlp, "GetNetworkConnectivityHint", None)
        if fn is None:
            return None
        hint_t = _hint_type()
        fn.argtypes = [ctypes.POINTER(hint_t)]
        fn.restype = wt.DWORD
        hint = hint_t()
        rc = int(fn(ctypes.byref(hint)))
        if rc != 0:
            return None
        return {"level": int(hint.ConnectivityLevel),
                "cost": int(hint.ConnectivityCost),
                "approaching_data_limit": bool(hint.ApproachingDataLimit),
                "over_data_limit": bool(hint.OverDataLimit),
                "roaming": bool(hint.Roaming)}
    except Exception:      # noqa: BLE001 - a probe must never raise
        return None


def _hint_verdict(hint):
    """Fast verdict for the two decisive hint levels, else None.

    Only InternetAccess and ConstrainedInternetAccess skip the detailed
    probe: the other levels (None / LocalAccess / Unknown / Hidden) need
    netsh to tell airplane mode from an unplugged cable, or the profile
    list for the interface name."""
    if not isinstance(hint, dict):
        return None
    try:
        level = int(hint.get("level", -1))
    except (TypeError, ValueError):
        return None
    if level == _HINT_INTERNET:
        return {"kind": FINE, "why": "the network reports internet access",
                "action": ""}
    if level == _HINT_CONSTRAINED:
        return {
            "kind": CAPTIVE,
            "why": ("Windows reports a constrained internet connection "
                    "(a sign-in page or a filter is in front of the "
                    "internet)"),
            "action": ("open any browser and finish the network's sign-in "
                       "page, or use a phone hotspot"),
        }
    return None


def probe(timeout=25.0, use_cache=True):
    """(kind, why, action) about the NETWORK as a whole. Never raises.

    The verdict is about reachability in general, not about one host: a
    captive portal blocks every host at once, which is exactly why the two
    product paths (GitHub, the report host) fail together.
    """
    with _LOCK:
        cached = _CACHE["value"]
        if use_cache and cached is not None and \
                time.monotonic() - _CACHE["at"] < _TTL:
            return dict(cached)
        gen = _GEN
    value = _hint_verdict(_read_hint())
    if value is None:
        value = _interpret(_read_network(timeout), _read_wlan(timeout))
    with _LOCK:
        if gen == _GEN:
            _CACHE["at"] = time.monotonic()
            _CACHE["value"] = value
    return dict(value)


# BACK-COMPATIBILITY with hookip.reach's public shape: (kind, why, action)
def verdict(timeout=25.0, use_cache=True):
    v = probe(timeout, use_cache)
    return v["kind"], v["why"], v["action"]


def invalidate():
    global _GEN
    with _LOCK:
        _GEN += 1
        _CACHE["value"] = None
        _CACHE["at"] = 0.0
        _LAST["at"] = 0.0


def blocked(timeout=25.0):
    """True only when the NETWORK (not our app) is the blocker.

    Throttled to once a minute: this runs on a HOT path (the status bar
    tick), and a probe costs a subprocess pair. Between probes the answer
    comes from the cache `probe()` fills - which also mops up the case
    where the cache is empty, because `v` is then simply None.
    """
    now = time.monotonic()
    with _LOCK:
        if now - _LAST["at"] < _TTL:
            v = _CACHE["value"]
            return bool(v and v["kind"] in (NO_INTERNET, CAPTIVE,
                                             RADIO_OFF, NO_LINK))
        # atomic claim: only one hot-path caller pays for the probe
        _LAST["at"] = now
    v = probe(timeout)
    return v["kind"] in (NO_INTERNET, CAPTIVE, RADIO_OFF, NO_LINK)


def _run(args, timeout):
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           timeout=timeout, creationflags=CREATE_NO_WINDOW)
        return (p.stdout or "") + (p.stderr or "")
    except Exception:      # noqa: BLE001 - a probe must never raise
        return ""


def _read_network(timeout):
    ps = (r"$ErrorActionPreference='SilentlyContinue';"
          r"$p = Get-NetConnectionProfile;"
          r"if (-not $p) { 'NONE' } else {"
          r" $p | ForEach-Object {"
          r"  @{ alias=[string]$_.InterfaceAlias; name=[string]$_.Name;"
          r"     cat=[int]$_.NetworkCategory;"
          r"     ipv4=[int]$_.IPv4Connectivity;"
          r"     ipv6=[int]$_.IPv6Connectivity } } |"
          r" ConvertTo-Json -Compress }")
    text = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 ps], timeout).strip()
    if not text:
        return None
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        if line == "NONE":
            return []
        if line.startswith(("[", "{")):
            try:
                got = json.loads(line)
            except ValueError:
                continue
            return got if isinstance(got, list) else [got]
    return None


def _parse_wlan_py(text):
    if "state" not in str(text or "").lower():
        return None
    state = ""
    radio_parts = []
    in_radio = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            in_radio = False
            continue
        key, sep, val = line.partition(":")
        # netsh INDENTS EVERY KEY ("    State   : disconnected"), so
        # leading whitespace means nothing. What separates a keyed line
        # from a continuation is the COLON: "Software Off" has none.
        has_key = bool(sep) and bool(key.strip())
        if has_key:
            k = key.strip().lower()
            in_radio = k == "radio status"
            if k == "state":
                state = val.strip().lower()
            elif in_radio:
                radio_parts.append(val.strip().lower())
        elif in_radio:
            radio_parts.append(stripped.lower())   # the wrapped half
        else:
            in_radio = False
    return {"state": state, "radio": " ".join(p for p in radio_parts if p)}


def _read_wlan(timeout):
    """{"state": ..., "radio": ...} or None when there is no wlan.

    "Radio status" WRAPS ONTO A SECOND, COLON-LESS LINE:
        Radio status           : Hardware On
                                 Software Off
    so a per-line "key: value" parse sees only "Hardware On" and would
    report airplane mode as a working radio. The continuation lines that
    belong to Radio status are therefore collected explicitly, and any
    later line that DOES carry a key ends the block.
    Rust serves the parsing when available; the Python parser stays."""
    text = _run(["netsh", "wlan", "show", "interfaces"], timeout)
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.netblock_parse_wlan(text)
            if isinstance(got, dict):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _parse_wlan_py(text)


def _connectivity(p):
    """The best connectivity level Windows reports for ONE profile.

    Get-NetConnectionProfile gives IPv4Connectivity and IPv6Connectivity on
    the same scale (live enum values): Disconnected=0, NoTraffic=1,
    Subnet=2, LocalNetwork=3, Internet=4. Only 4 is internet access; 3 is
    "connected, no internet" (LocalNetwork). Reading only the v4 line made
    an IPv6-only link look dead.
    """
    try:
        return max(int(p.get("ipv4") or 0), int(p.get("ipv6") or 0))
    except (TypeError, ValueError, AttributeError):
        return 0


def _any_online(profiles) -> bool:
    """True when some interface reports real internet (v4 or v6 >= 4).

    `profiles` None means "could not read" - not "offline" - so it is NOT
    treated as online, and the caller decides what else it knows.
    """
    # BOTH FAMILIES COUNT. Reading only IPv4 told a machine whose Wi-Fi is
    # IPv6-only (or a tunnel that carries only v6) that it has no internet:
    # the verdict then said "no internet" while the browser worked. Windows
    # reports 4 (Internet) for real internet on either family's line of
    # Get-NetConnectionProfile; 3 (LocalNetwork) is still local-only.
    return any(_connectivity(p) >= _CONN_INTERNET for p in profiles or [])


def _interpret(profiles, wlan):
    # A malformed profile entry (non-dict JSON) is ignored instead of
    # raising AttributeError out of the never-raises probe.
    if profiles is not None:
        profiles = [p for p in profiles if isinstance(p, dict)]
    if not isinstance(wlan, dict):
        wlan = {}
    radio = str(wlan.get("radio") or "").lower()
    state = str(wlan.get("state") or "").lower()
    # A RADIO THAT IS OFF IS A FACT EVEN WHEN THE PROFILE LIST IS NOT
    # READABLE. Returning "unknown" first (the old order) meant a machine
    # where Get-NetConnectionProfile failed could never report airplane
    # mode - the one case where the user most needs to be told. The radio
    # still only WINS when nothing is online, which `profiles is not None`
    # plus highest_connectivity < 3 guarantees.
    if wlan and "software off" in radio and \
            not _any_online(profiles):
        return {
            "kind": RADIO_OFF,
            "why": "the Wi-Fi radio is switched off on this PC and no other "
                   "connection is online",
            "action": ("turn Wi-Fi back on (Windows Settings > Network & "
                       "internet > Wi-Fi, or the airplane-mode key on the "
                       "keyboard), or plug in the network cable"),
        }
    if profiles is None:
        return {"kind": UNKNOWN, "why": "the network state could not be read",
                "action": ""}
    # ---- does ANY interface carry internet? ---------------------------
    # MEASURED FALSE POSITIVE this prevents: on this machine the Wi-Fi radio
    # reports "Software Off" while ETHERNET is fully online. A radio-off
    # verdict would then tell an online user to turn Wi-Fi on - a wrong
    # answer about a working connection, the exact class of bug this round
    # exists to remove. The radio only decides the outcome when nothing
    # else reaches the internet.
    best = max((_connectivity(p) for p in profiles), default=0)
    if best >= _CONN_INTERNET:
        return {"kind": FINE, "why": "the network reports internet access",
                "action": ""}
    # ---- the OS says LOCAL NETWORK ONLY: a portal or a filter ---------
    # Checked BEFORE the radio: a captive portal run over ETHERNET exists,
    # and "turn Wi-Fi on" would be useless advice for it. The real enum is
    # 3 = LocalNetwork ("connected, no internet"); the old code read this
    # scale as 0..3, called 3 Internet, and so reported a portal-only
    # network as FINE. 2 = Subnet is local-subnet-only, handled below.
    if best == _CONN_LOCAL_NETWORK:
        name = ""
        alias = ""
        for p in profiles:
            name = str(p.get("name") or name)
            alias = str(p.get("alias") or alias)
        where = f"{alias} / {name}".strip(" /")
        return {
            "kind": CAPTIVE,
            "why": (f"Windows reports a local-only connection on {where} "
                    "(connected, no internet) - a sign-in page or a filter "
                    "is in front of the internet"),
            "action": ("open any browser and finish the network's sign-in "
                       "page, or use a phone hotspot"),
        }
    # (the radio-off case is decided ABOVE, before the profile check)
    if not profiles:
        if wlan and state in ("disconnected", "disconnecting"):
            return {
                "kind": NO_LINK,
                "why": "no network connection is established",
                "action": ("connect to Wi-Fi or plug the cable back in - "
                           "HookIP retries automatically"),
            }
        return {"kind": NO_LINK,
                "why": "this PC has no network connection",
                "action": "connect to Wi-Fi or plug in the cable"}

    # ---- the OS itself says there is NO internet ----------------------
    # best is already < 3 here (4 returned FINE, 3 returned the portal
    # verdict above), so this is connectivity 0/1/2: nothing usable.
    name = ""
    alias = ""
    for p in profiles:
        name = str(p.get("name") or name)
        alias = str(p.get("alias") or alias)
    where = f"{alias} / {name}".strip(" /")
    return {
        "kind": NO_INTERNET,
        "why": f"Windows reports no internet on {where or 'this network'}",
        "action": ("if the browser opens sites, press Restore internet; "
                   "otherwise reconnect to Wi-Fi or use a phone hotspot"),
    }


class NetworkChangeWatcher:
    """Event that wakes when Windows reports a network change.

    Registers NotifyNetworkConnectivityHintChange (Windows 10 2004+),
    NotifyIpInterfaceChange (Windows Vista+) and NotifyRouteChange2
    (Windows Vista+) on iphlpapi. All callbacks run on system threads and
    ONLY set a threading.Event: the documented rule is that
    CancelMibChangeNotify2 must not be called from the callback thread
    (deadlock), so stop() cancels the handles from the caller's thread.
    Failures are silent: callers keep their timed poll as the fallback on
    older Windows."""

    def __init__(self):
        self.event = threading.Event()
        self._handles = []
        self._callbacks = []
        self._cancel = None
        self._started = False

    def start(self):
        if self._started:
            return bool(self._handles)
        if os.name != "nt":
            return False
        self._started = True
        try:
            import ctypes
            import ctypes.wintypes as wt
            iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
            cancel = getattr(iphlp, "CancelMibChangeNotify2", None)
            if cancel is None:
                return False
            cancel.argtypes = [wt.HANDLE]
            cancel.restype = wt.DWORD
            self._cancel = cancel
            hint_fn = getattr(iphlp, "NotifyNetworkConnectivityHintChange",
                              None)
            if hint_fn is not None:
                hint_t = _hint_type()
                cb_t = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, hint_t)

                @cb_t
                def _on_hint(_ctx, _hint):
                    try:
                        self.event.set()
                    except Exception:      # noqa: BLE001
                        pass

                self._callbacks.append(_on_hint)
                hint_fn.argtypes = [cb_t, ctypes.c_void_p, wt.BOOL,
                                    ctypes.POINTER(wt.HANDLE)]
                hint_fn.restype = wt.DWORD
                handle = wt.HANDLE()
                rc = int(hint_fn(_on_hint, None, False, ctypes.byref(handle)))
                if rc == 0 and handle.value:
                    self._handles.append(handle)
            iface_fn = getattr(iphlp, "NotifyIpInterfaceChange", None)
            if iface_fn is not None:
                cb_if_t = ctypes.WINFUNCTYPE(None, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_int)

                @cb_if_t
                def _on_iface(_ctx, _row, _kind):
                    try:
                        self.event.set()
                    except Exception:      # noqa: BLE001
                        pass

                self._callbacks.append(_on_iface)
                iface_fn.argtypes = [ctypes.c_ushort, cb_if_t,
                                     ctypes.c_void_p, wt.BOOL,
                                     ctypes.POINTER(wt.HANDLE)]
                iface_fn.restype = wt.DWORD
                handle2 = wt.HANDLE()
                rc2 = int(iface_fn(0, _on_iface, None, False,
                                   ctypes.byref(handle2)))
                if rc2 == 0 and handle2.value:
                    self._handles.append(handle2)
            route_fn = getattr(iphlp, "NotifyRouteChange2", None)
            if route_fn is not None:
                cb_route_t = ctypes.WINFUNCTYPE(None, ctypes.c_void_p,
                                                ctypes.c_void_p, ctypes.c_int)

                @cb_route_t
                def _on_route(_ctx, _row, _kind):
                    try:
                        self.event.set()
                    except Exception:      # noqa: BLE001
                        pass

                self._callbacks.append(_on_route)
                route_fn.argtypes = [ctypes.c_ushort, cb_route_t,
                                     ctypes.c_void_p, wt.BOOL,
                                     ctypes.POINTER(wt.HANDLE)]
                route_fn.restype = wt.DWORD
                handle3 = wt.HANDLE()
                rc3 = int(route_fn(0, _on_route, None, False,
                                   ctypes.byref(handle3)))
                if rc3 == 0 and handle3.value:
                    self._handles.append(handle3)
        except Exception:      # noqa: BLE001 - watcher is an optimization
            return False
        return bool(self._handles)

    def wait(self, timeout):
        """Wait up to timeout s for a change; clears the flag if set."""
        woke = self.event.wait(timeout)
        if woke:
            self.event.clear()
        return bool(woke)

    def stop(self):
        """Deregister from the caller's thread (never from a callback)."""
        handles, self._handles = self._handles, []
        cancel = self._cancel
        self._cancel = None
        for handle in handles:
            try:
                if cancel is not None:
                    cancel(handle)
            except Exception:      # noqa: BLE001 - closing must never raise
                pass
        self._started = False
