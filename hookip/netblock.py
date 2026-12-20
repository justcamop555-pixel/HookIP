"""Is the NETWORK (not this PC, not HookIP) stopping us - and how?

WHY THIS EXISTS. Users said HookIP "did not detect that a firewall or the
system network blocked exactly this app". The app could already tell
"connected" from "refused"; what it could NOT say is the handful of states
a school, office or hotel network puts a machine in, where the adapter is
up and an IP exists but nothing is allowed out.

WHAT IS MEASURED (standard user, none of it needs admin - rule 7):
  - `netsh wlan show interfaces` ........ ~100 ms: SSID, State,
    "Radio status: ... Software Off" (airplane mode is Software Off)
  - `Get-NetConnectionProfile` ........... ~600 ms: InterfaceAlias,
    NetworkCategory (0 Public / 1 Private / 2 Domain), and per-family
    connectivity (0 none, 1 Subnet, 2 LocalNetwork, 3 Internet)
  - `InternetGetConnectedState` .......... useless here: it answered True
    with flags=18 while the Wi-Fi radio reported "Software Off", so it
    tests SQM/proxy policy, not reachability. Deliberately NOT used.
  - HNetCfg.NetworkListManager COM is NOT REGISTERED on this machine
    (0x80040154), so the NLM API is not a dependency.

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
    value = _interpret(_read_network(timeout), _read_wlan(timeout))
    with _LOCK:
        _CACHE["at"] = time.monotonic()
        _CACHE["value"] = value
    return dict(value)


# BACK-COMPATIBILITY with hookip.reach's public shape: (kind, why, action)
def verdict(timeout=25.0, use_cache=True):
    v = probe(timeout, use_cache)
    return v["kind"], v["why"], v["action"]


def invalidate():
    with _LOCK:
        _CACHE["value"] = None
        _CACHE["at"] = 0.0


def blocked(timeout=25.0):
    """True only when the NETWORK (not our app) is the blocker.

    Throttled to once a minute: this runs on a HOT path (the status bar
    tick), and a probe costs a subprocess pair. Between probes the answer
    comes from the cache `probe()` fills - which also mops up the case
    where the cache is empty, because `v` is then simply None.
    """
    now = time.monotonic()
    if now - _LAST["at"] < _TTL:
        with _LOCK:
            v = _CACHE["value"]
        return bool(v and v["kind"] in (NO_INTERNET, CAPTIVE, RADIO_OFF,
                                         NO_LINK))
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


def _read_wlan(timeout):
    """{"state": ..., "radio": ...} or None when there is no wlan.

    "Radio status" WRAPS ONTO A SECOND, COLON-LESS LINE:
        Radio status           : Hardware On
                                 Software Off
    so a per-line "key: value" parse sees only "Hardware On" and would
    report airplane mode as a working radio. The continuation lines that
    belong to Radio status are therefore collected explicitly, and any
    later line that DOES carry a key ends the block.
    """
    text = _run(["netsh", "wlan", "show", "interfaces"], timeout)
    if "State" not in text:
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


def _connectivity(p):
    """The best connectivity level Windows reports for ONE profile.

    Get-NetConnectionProfile gives IPv4Connectivity and IPv6Connectivity on
    the same scale, where 4 is the strongest "Internet" state and 3 is
    "Internet". Reading only the v4 line made an IPv6-only link look dead.
    """
    try:
        return max(int(p.get("ipv4") or 0), int(p.get("ipv6") or 0))
    except (TypeError, ValueError, AttributeError):
        return 0


def _any_online(profiles) -> bool:
    """True when some interface reports real internet (v4 or v6 >= 3).

    `profiles` None means "could not read" - not "offline" - so it is NOT
    treated as online, and the caller decides what else it knows.
    """
    # BOTH FAMILIES COUNT. Reading only IPv4 told a machine whose Wi-Fi is
    # IPv6-only (or a tunnel that carries only v6) that it has no internet:
    # the verdict then said "no internet" while the browser worked. Windows
    # reports 3/4 for Internet on the v6 line of Get-NetConnectionProfile,
    # which is the same scale as the v4 one.
    return any(_connectivity(p) >= 3 for p in profiles or [])


def _interpret(profiles, wlan):
    # A RADIO THAT IS OFF IS A FACT EVEN WHEN THE PROFILE LIST IS NOT
    # READABLE. Returning "unknown" first (the old order) meant a machine
    # where Get-NetConnectionProfile failed could never report airplane
    # mode - the one case where the user most needs to be told. The radio
    # still only WINS when nothing is online, which `profiles is not None`
    # plus highest_connectivity < 3 guarantees.
    if wlan and "software off" in (wlan.get("radio") or "") and \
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
    if best >= 3:
        return {"kind": FINE, "why": "the network reports internet access",
                "action": ""}
    # ---- the OS says LOCAL NETWORK ONLY: a portal or a filter ---------
    # Checked BEFORE the radio: a captive portal run over ETHERNET exists,
    # and "turn Wi-Fi on" would be useless advice for it. IPv4Connectivity
    # 2 = LocalNetwork, which is Windows' "connected, no internet".
    if best == 2:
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
        if wlan and wlan.get("state") in ("disconnected", "disconnecting"):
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
    # best is already < 2 here (3 returned fine, 2 returned the portal
    # verdict above), so this is IPv4Connectivity 0/1: nothing usable.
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
