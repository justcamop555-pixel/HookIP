"""A firewall or network that blocks HOOKIP ITSELF must be detected.

The user's report: "users claim Hookip did not detecting that if any firewall
or system firewall block extactly app. it needs improve detect that could
block network or wifi for using this app."

What was actually wrong: the app could tell "connected" from "refused", but
never asked the LOCAL layers. A Windows Firewall outbound BLOCK rule for
HookIP.exe produced exactly the same sentence as an unplugged cable, so the
user chased their router while Windows dropped every packet.

This suite pins both detectors and - this is the part that matters - the
FALSE POSITIVES, because a wrong verdict is worse than no verdict:

  - an INBOUND block rule is not a block on us (we make outbound calls),
  - a DISABLED rule blocks nothing,
  - an ALLOW rule blocks nothing,
  - "firewall on, no rule for us" must never be reported as blocked,
  - a Wi-Fi radio that is off while ETHERNET is online is NOT a block
    (measured on this very machine: Wi-Fi "Software Off" + Ethernet working),
  - an unreadable firewall must say "unknown", never "blocked".
"""
import inspect
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hookip import app as appmod                                # noqa: E402
from hookip import diagui, fwblock, netblock                    # noqa: E402

RESULTS = []


def check(name, cond, extra=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (
        " " + str(extra) if extra else ""), flush=True)


ON = {"1": True, "2": True, "4": True}
OFF = {"1": False, "2": False, "4": False}


def _fw(app_rules=None, out_blocks=None, profiles=ON, service="Running",
        **extra):
    raw = {"ok": True, "service": service, "profiles": profiles,
           "app_rules": app_rules or [], "out_blocks": out_blocks or []}
    raw.update(extra)
    return fwblock._interpret(raw)


def _rule(direction=1, action=0, enabled=True, name="HookIP"):
    return {"name": name, "app": "C:\\HookIP\\HookIP.exe",
            "direction": direction, "action": action, "enabled": enabled}


def main():
    # ---- 1. THE RULE THAT ACTUALLY BLOCKS US ---------------------------
    v = _fw([_rule(1, 0, True)])
    check("firewall: an outbound BLOCK rule for HookIP is DETECTED",
          v["kind"] == fwblock.APP_BLOCKED, v["kind"])
    check("firewall: ...and it is reported as blocked", v["blocked"] is True)
    check("firewall: ...and the reason names the firewall, not the network",
          "Windows Firewall" in v["why"] and "OUTBOUND" in v["why"],
          v["why"][:80])
    check("firewall: ...and the action is a place the USER can go",
          "Windows Security" in v["action"]
          and "Allow an app" in v["action"], v["action"][:80])
    check("firewall: ...and offers the exact optional admin command",
          "Remove-NetFirewallRule" in v["action"]
          and "New-NetFirewallRule" in v["action"]
          and "administrator PowerShell" in v["action"], v["action"][:160])
    import unittest.mock as _mock
    _rc = _rule(1, 0, True, name="Hook IP's block")
    _rc["app"] = r"C:\Apps\HookIP\HookIP.exe"
    with _mock.patch.object(fwblock, "_our_exe",
                            lambda: r"C:\Apps\HookIP\HookIP.exe"):
        _vc = _fw([_rc])
    check("firewall: admin command carries the real exe path and escapes "
          "the rule name",
          "-Program 'C:\\Apps\\HookIP\\HookIP.exe'" in _vc["action"]
          and "-DisplayName 'Hook IP''s block'" in _vc["action"],
          _vc["action"][:220])
    check("firewall: admin fix is labelled optional, never the app's way",
          "optional" in _vc["action"].lower()
          and "never runs this itself" in _vc["action"], _vc["action"][:120])
    # the rule name is what the user must find in the list
    check("firewall: the offending rule is named for the user",
          "HookIP" in v["why"], v["why"][:80])

    # ---- 2. THE THREE FALSE POSITIVES THAT MUST NOT FIRE ---------------
    # An inbound block cannot stop HookIP: every call it makes is outbound.
    v = _fw([_rule(0, 0, True)])
    check("firewall: an INBOUND block rule is NOT called a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    # A disabled rule is not a rule.
    v = _fw([_rule(1, 0, False)])
    check("firewall: a DISABLED block rule is NOT called a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    # An allow rule is the opposite of a block.
    v = _fw([_rule(1, 1, True)])
    check("firewall: an ALLOW rule is NOT called a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    # A BLOCK rule stored only for a profile that is NOT active right now
    # (Public while the PC is on Domain) does not block anything: reporting
    # it as APP_BLOCKED was a false positive.
    _pub_only = _rule(1, 0, True)
    _pub_only["profiles"] = "4"
    v = _fw([_pub_only], current=1)
    check("firewall: a Public-only block rule on a Domain network is NOT "
          "called a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    check("firewall: ...and the inactive rule is still named as inactive",
          "not active" in v["why"] and "HookIP" in v["why"], v["why"][:90])
    v = _fw([_pub_only], current=4)
    check("firewall: the same rule IS a block on the Public profile",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    # A SCOPED block rule (UDP only) must not claim 'every update check and
    # report is dropped' - it only drops the traffic that matches.
    _udp = _rule(1, 0, True)
    _udp.update(protocol=17, remote_ports="443")
    v = _fw([_udp])
    check("firewall: a UDP-only block rule is described as scoped, not total",
          v["kind"] == fwblock.APP_BLOCKED
          and "SCOPED" in v["why"] and "UDP" in v["why"]
          and "remote port 443" in v["why"]
          and "every update check and report is dropped" not in v["why"],
          v["why"][:120])
    # Firewall on, nothing about us: honest, and NOT blocked.
    v = _fw([])
    check("firewall: 'firewall on, no rule for us' is NOT a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    check("firewall: ...and it says the firewall is on, so it is useful",
          "on" in v["why"].lower() and "no rule" in v["why"].lower(),
          v["why"][:80])

    # ---- 2b. DEFAULT-DENY OUTBOUND: THE APP-SPECIFIC RESTRICTION ------
    # The corporate/hardened shape: Windows Firewall blocks outbound that
    # matches no allow rule. There is NO block rule naming HookIP; the old
    # verdict said "no rule mentions HookIP, the cause is elsewhere" while
    # every update/report was dropped.
    BLOCK_DEF = {"1": 0, "2": 0, "4": 0}
    ALLOW_DEF = {"1": 1, "2": 1, "4": 1}
    v = _fw([], default_out=BLOCK_DEF, current=4)
    check("firewall: default-BLOCK outbound with no allow rule for HookIP "
          "is DETECTED as a block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"] is True, v["kind"])
    check("firewall: ...and it says the default policy is what blocks",
          "no matching allow rule" in v["why"]
          and "BLOCK OUTBOUND" in v["why"], v["why"][:120])
    check("firewall: ...and the action sends the user to allow the app",
          "Windows Security" in v["action"] and "Allow an app" in v["action"],
          v["action"][:80])
    # an allow rule that carries HTTPS means HookIP is NOT blocked
    v = _fw([_rule(1, 1, True, name="HookIP allow")], default_out=BLOCK_DEF,
            current=4)
    check("firewall: default-BLOCK + a full ALLOW rule for HookIP is NOT "
          "called a block",
          v["kind"] == fwblock.APP_ALLOWED and not v["blocked"], v["kind"])
    check("firewall: ...and it names the allow rule that lets the app out",
          "HookIP allow" in v["why"], v["why"][:100])
    # scoped allow rules that do not carry HTTPS (UDP only / port 80 only)
    for label, extra in (("UDP only", {"protocol": 17}),
                         ("HTTP port 80 only", {"protocol": 6,
                                                "remote_ports": "80"})):
        r = _rule(1, 1, True, name="HookIP scoped")
        r.update(extra)
        v = _fw([r], default_out=BLOCK_DEF, current=4)
        check(f"firewall: default-BLOCK + an ALLOW rule ({label}) that does "
              "not cover HTTPS still reads blocked",
              v["kind"] == fwblock.APP_BLOCKED and v["blocked"],
              v["kind"] + " " + str(v.get("why", ""))[:60])
    # a TCP/443 allow rule covers HookIP's HTTPS calls
    r = _rule(1, 1, True, name="HookIP HTTPS")
    r.update(protocol=6, remote_ports="443")
    v = _fw([r], default_out=BLOCK_DEF, current=4)
    check("firewall: default-BLOCK + an HTTPS (TCP/443) ALLOW rule is "
          "allowed",
          v["kind"] == fwblock.APP_ALLOWED and not v["blocked"], v["kind"])
    # the default-block policy only on a NON-active profile is not a block
    v = _fw([], default_out={"1": 1, "2": 1, "4": 0}, current=1)
    check("firewall: default-BLOCK on an inactive profile is NOT a block",
          v["kind"] != fwblock.APP_BLOCKED and not v["blocked"], v["kind"])
    # a disabled allow rule does not cover
    v = _fw([_rule(1, 1, False, name="HookIP allow")], default_out=BLOCK_DEF,
            current=4)
    check("firewall: a DISABLED allow rule does not lift a default block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    # the default-ALLOW policy keeps the honest path, but an ALLOW rule
    # that names HookIP must not be described as absent
    v = _fw([_rule(1, 1, True, name="HookIP allow")], default_out=ALLOW_DEF,
            current=4)
    check("firewall: an ALLOW rule is never described as 'no rule mentions "
          "HookIP'",
          v["kind"] == fwblock.NO_RULE and "no rule mentions HookIP"
          not in v["why"] and "HookIP allow" in v["why"], v["why"][:100])

    # ---- 2c. FIREWALL OFF ON THE ACTIVE PROFILE ONLY -------------------
    # A BLOCK rule on a profile whose firewall is DISABLED is inert.
    v = _fw([_rule(1, 0, True)], profiles={"1": True, "2": True, "4": False},
            default_out=ALLOW_DEF, current=4)
    check("firewall: a BLOCK rule while the active profile's firewall is "
          "OFF is NOT a block",
          v["kind"] == fwblock.FIREWALL_OFF and not v["blocked"], v["kind"])
    check("firewall: ...and the reason names the active profile",
          "active profile" in v["why"] and "Public" in v["why"],
          v["why"][:100])
    # other-product block rules stored only for an inactive profile are not
    # reported as filtering this connection
    v = _fw([], out_blocks=["killer :: C:\\killer.exe :: p=1"], current=4)
    check("firewall: a third-party block rule for an INACTIVE profile is "
          "not blamed here",
          "another product" not in v["why"], v["why"][:90])
    v = _fw([], out_blocks=["killer :: C:\\killer.exe :: p=4"], current=4)
    check("firewall: ...the same rule on the ACTIVE profile IS surfaced",
          "another product" in v["why"], v["why"][:90])

    # ---- 2d. ANOTHER COPY'S RULE IS NOT THIS COPY'S BLOCK -------------
    # Windows matches a program rule by its EXACT path; the probe accepts
    # a rule when its name or program contains the needle "HookIP". A
    # rule for an old download or the _x64 twin, or a rule merely NAMED
    # after the app for another program, must not become APP_BLOCKED for
    # the copy that is running.
    _real_self = fwblock._our_exe
    try:
        fwblock._our_exe = lambda: r"C:\HookIP\HookIP.exe"
        _other = _rule(1, 0, True, name="HookIP (old copy)")
        _other["app"] = r"D:\Downloads\HookIP.exe"
        v = _fw([_other])
        check("firewall: a BLOCK rule for ANOTHER copy of the exe is NOT "
              "called a block of this one",
              v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
        check("firewall: ...and the reason says the rule is for a "
              "different program path",
              "DIFFERENT program path" in v["why"]
              and "do not block" in v["why"], v["why"][:120])
        _named = _rule(1, 0, True, name="Block HookIP updater")
        _named["app"] = r"C:\Other\helper.exe"
        v = _fw([_named])
        check("firewall: a rule NAMED after HookIP for another program is "
              "not a block",
              v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
        v = _fw([_rule(1, 0, True, name="HookIP block")])
        check("firewall: the rule for THIS exe path is still a block",
              v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
        _allp = _rule(1, 0, True, name="Block HookIP")
        _allp["app"] = ""
        v = _fw([_allp])
        check("firewall: an all-programs BLOCK rule named for HookIP still "
              "counts",
              v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
        v = _fw([dict(_rule(1, 0, True), app=r"c:\hookip\hookip.EXE")])
        check("firewall: the exe path is compared case-insensitively",
              v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
        # an ALLOW rule for another copy must not lift a default block either
        _oa = _rule(1, 1, True, name="HookIP allow (old copy)")
        _oa["app"] = r"D:\Downloads\HookIP.exe"
        v = _fw([_oa], default_out={"1": 0, "2": 0, "4": 0}, current=4)
        check("firewall: an ALLOW rule for ANOTHER copy does not lift a "
              "default block of this one",
              v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    finally:
        fwblock._our_exe = _real_self

    # ---- 2e. WILDCARD-PROGRAM ALLOW RULES UNDER DEFAULT-DENY -----------
    # A default-BLOCK policy often allows HTTPS for ALL programs (empty
    # ApplicationName). HookIP is then NOT blocked, and the verdict must
    # not claim it is.
    _wa = {"name": "HTTPS all apps", "enabled": True, "profiles": "4",
           "protocol": 6, "remote_ports": "443", "local_ports": "",
           "remote_addr": "", "service_name": ""}
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_wa])
    check("firewall: default-BLOCK + a wildcard ALLOW rule covering HTTPS "
          "is NOT called a block",
          v["kind"] == fwblock.APP_ALLOWED and not v["blocked"], v["kind"])
    check("firewall: ...and the reason names the all-programs rule",
          "all programs" in v["why"] and "HTTPS all apps" in v["why"],
          v["why"][:110])
    _wa80 = dict(_wa, name="HTTP all apps", remote_ports="80")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_wa80])
    check("firewall: a wildcard ALLOW rule for port 80 only does not lift "
          "a default block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    _waudp = dict(_wa, name="DNS all apps", protocol=17, remote_ports="53")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_waudp])
    check("firewall: a wildcard UDP ALLOW rule does not lift a default "
          "block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    _wain = dict(_wa, name="HTTPS domain only", profiles="1")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_wain])
    check("firewall: a wildcard ALLOW rule on an INACTIVE profile does not "
          "lift a default block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    _walocal = dict(_wa, name="HTTPS pinned local", local_ports="50000")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_walocal])
    check("firewall: a wildcard ALLOW rule pinned to one local port does "
          "not lift a default block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    # a per-user rule (LocalUserOwner) owned by ANOTHER user does not apply
    _waother = dict(_wa, name="HTTPS other user",
                    owner="S-1-5-21-9-9-9-9-1002")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_waother],
            me="S-1-5-21-9-9-9-9-1001")
    check("firewall: a wildcard ALLOW rule owned by ANOTHER user does not "
          "lift a default block",
          v["kind"] == fwblock.APP_BLOCKED and v["blocked"], v["kind"])
    _wamine = dict(_wa, name="HTTPS this user",
                   owner="S-1-5-21-9-9-9-9-1001")
    v = _fw([], default_out=BLOCK_DEF, current=4, wild_allow=[_wamine],
            me="S-1-5-21-9-9-9-9-1001")
    check("firewall: ...the same rule owned by THIS user does lift it",
          v["kind"] == fwblock.APP_ALLOWED and not v["blocked"], v["kind"])
    # a source run under python3.exe is still a source run
    check("firewall: python3.exe is recognized as an interpreter, not a "
          "frozen app",
          fwblock._is_python_exe(r"C:\Python315\python3.exe")
          and fwblock._is_python_exe(r"C:\Windows\py.exe")
          and not fwblock._is_python_exe(r"C:\HookIP\HookIP.exe"), "")

    # ---- 3. FIREWALL OFF IS INFORMATION, NOT A BLOCK -------------------
    v = _fw([], profiles=OFF, service="Stopped")
    check("firewall: off on every profile is FIREWALL_OFF, not a block",
          v["kind"] == fwblock.FIREWALL_OFF and not v["blocked"], v["kind"])

    # ---- 4. AN UNREADABLE FIREWALL MUST NEVER SAY "BLOCKED" ------------
    for label, raw in (("PowerShell denied the API", {"_error": "denied"}),
                       ("the script threw", {"ok": False, "error": "x"}),
                       ("no output at all", {})):
        v = fwblock._interpret(raw)
        check(f"firewall: {label} reads as UNKNOWN, never blocked",
              v["kind"] == fwblock.UNKNOWN and not v["blocked"], v["kind"])
    check("firewall: an unknown verdict still explains itself",
          "could not be read" in fwblock._interpret({})["why"])

    # ---- 5. A THIRD-PARTY FILTER IS MENTIONED, NOT ACCUSED -------------
    v = _fw([], out_blocks=["killer :: C:\\killer.exe"])
    check("firewall: another product's outbound blocks are surfaced",
          "another product" in v["why"] and not v["blocked"], v["why"][:70])

    # ---- 6. THE NETWORK LAYER: every state, and the measured trap ------
    WLAN_OFF = {"state": "disconnected",
                "radio": "hardware on software off"}
    WLAN_ON = {"state": "connected", "radio": "hardware on software on"}

    def _nb(profiles, wlan):
        return netblock._interpret(profiles, wlan)

    ok = _nb([{"alias": "Ethernet", "name": "Office", "ipv4": 4}], WLAN_OFF)
    check("network: an ONLINE machine with the Wi-Fi radio off is FINE "
          "(the measured false positive)", ok["kind"] == netblock.FINE,
          ok["kind"])
    # LIVE ENUM (Get-NetConnectionProfile): 0 Disconnected, 1 NoTraffic,
    # 2 Subnet, 3 LocalNetwork, 4 Internet. LocalNetwork=3 is Windows'
    # "connected, no internet"; the old code treated 3 as Internet and
    # reported a portal-only network as FINE.
    local = _nb([{"alias": "Wi-Fi", "name": "School", "ipv4": 3}], WLAN_ON)
    check("network: LocalNetwork (3) 'connected, no internet' reads as a "
          "sign-in page", local["kind"] == netblock.CAPTIVE, local["kind"])
    check("network: LocalNetwork (3) alone is NEVER reported FINE",
          local["kind"] != netblock.FINE, local["kind"])
    check("network: ...and the advice is to finish the sign-in page",
          "sign-in" in local["action"].lower(), local["action"][:70])
    subnet = _nb([{"alias": "Wi-Fi", "name": "School", "ipv4": 2}], WLAN_ON)
    check("network: Subnet (2) is no_internet, not a portal verdict",
          subnet["kind"] == netblock.NO_INTERNET, subnet["kind"])
    ipv6_only = _nb([{"alias": "Wi-Fi", "name": "Office", "ipv4": 0,
                      "ipv6": 4}], WLAN_ON)
    check("network: IPv6 Internet (4) is FINE on its own",
          ipv6_only["kind"] == netblock.FINE, ipv6_only["kind"])
    air = _nb(None, WLAN_OFF)
    check("network: airplane mode (radio software off) is DETECTED",
          air["kind"] == netblock.RADIO_OFF, air["kind"])
    nolink = _nb([], {"state": "disconnected", "radio": "hardware on "
                                                     "software on"})
    check("network: no connection at all reads as NO_LINK",
          nolink["kind"] == netblock.NO_LINK, nolink["kind"])
    none = _nb([{"alias": "Wi-Fi", "name": "Cafe", "ipv4": 0}], WLAN_ON)
    check("network: an adapter with no internet reads as NO_INTERNET",
          none["kind"] == netblock.NO_INTERNET, none["kind"])
    unknown = _nb(None, None)
    check("network: an unreadable state is UNKNOWN, never 'blocked'",
          unknown["kind"] == netblock.UNKNOWN, unknown["kind"])
    malformed = _nb([None, "bad", 7], WLAN_ON)
    check("network: malformed profile entries are ignored, never raise",
          malformed["kind"] == netblock.NO_LINK, malformed["kind"])

    # ---- 7. THE RADIO-OFF LINE IS A WRAPPED netsh LINE ------------------
    # netsh prints the radio on TWO lines and the second has no key:
    #     Radio status : Hardware On
    #                    Software Off
    # A naive per-line "key: value" parse sees only "Hardware On" and calls
    # airplane mode a working radio. The parser is pinned against that text.
    sample = (
        "\nThere is 1 interface on the system: \n\n"
        "    Name                   : Wi-Fi\n"
        "    State                  : disconnected\n"
        "    Radio status           : Hardware On\n"
        "                             Software Off\n")
    real_run = netblock._run
    try:
        netblock._run = lambda args, timeout: sample
        got = netblock._read_wlan(5) or {}
    finally:
        netblock._run = real_run
    check("network: a WRAPPED 'Software Off' line is parsed (airplane mode)",
          "software off" in (got.get("radio") or ""), str(got))
    check("network: the state line is parsed too",
          got.get("state") == "disconnected", str(got))
    _lower_wlan = netblock._parse_wlan_py(
        "    state : connected\n    radio status : Hardware On\n")
    check("network: lowercase state/radio keys parse the same way",
          _lower_wlan == {"state": "connected", "radio": "hardware on"},
          str(_lower_wlan))
    _upper_radio = netblock._interpret(
        [], {"state": "Disconnected", "radio": "Hardware On Software Off"})
    _upper_state = netblock._interpret(
        [], {"state": "Disconnected", "radio": "Hardware On"})
    check("network: _interpret normalizes mixed-case state/radio",
          _upper_radio.get("kind") == netblock.RADIO_OFF
          and _upper_state.get("kind") == netblock.NO_LINK,
          f"{_upper_radio.get('kind')} / {_upper_state.get('kind')}")
    # invalidate() during an in-flight probe must prevent that stale probe
    # from repopulating the cache. Force the detailed path (hint None) so
    # the probe actually calls _read_network on this online machine.
    _real_net, _real_wlan = netblock._read_network, netblock._read_wlan
    _real_hint = netblock._read_hint
    _race_calls = []
    try:
        netblock.invalidate()

        def _race_net(_timeout):
            _race_calls.append(1)
            netblock.invalidate()
            return [{"alias": "Wi-Fi", "name": "Test", "cat": 1,
                     "ipv4": 4, "ipv6": 0}]

        netblock._read_network = _race_net
        netblock._read_wlan = lambda _timeout: None
        netblock._read_hint = lambda: None
        netblock.probe(use_cache=False)
        netblock.probe()
        check("network: invalidate() during a probe prevents stale caching",
              len(_race_calls) == 2, f"{len(_race_calls)} read(s)")
    finally:
        netblock._read_network, netblock._read_wlan = _real_net, _real_wlan
        netblock._read_hint = _real_hint
        netblock.invalidate()

    # ---- 6b. THE NATIVE FAST PATH (GetNetworkConnectivityHint) ---------
    # Measured ~0.03 ms against ~1 s for the PowerShell pair. Only the two
    # decisive levels skip the subprocesses; everything else falls back.
    def _no_subprocess(_timeout):
        raise AssertionError("subprocess probe ran on a decisive hint")

    try:
        netblock.invalidate()
        netblock._read_hint = lambda: {"level": 3, "cost": 1}
        netblock._read_network = _no_subprocess
        netblock._read_wlan = _no_subprocess
        fast_ok = netblock.probe(use_cache=False)
        check("network: InternetAccess hint answers FINE without spawning",
              fast_ok.get("kind") == netblock.FINE, str(fast_ok))
        netblock.invalidate()
        netblock._read_hint = lambda: {"level": 4, "cost": 1}
        fast_cap = netblock.probe(use_cache=False)
        check("network: ConstrainedInternetAccess hint answers CAPTIVE",
              fast_cap.get("kind") == netblock.CAPTIVE
              and "sign-in" in str(fast_cap.get("action", "")).lower(),
              str(fast_cap))
        netblock.invalidate()
        netblock._read_hint = lambda: {"level": 1, "cost": 1}
        netblock._read_network = lambda _t: [{"alias": "Wi-Fi",
                                              "name": "Test", "ipv4": 4}]
        netblock._read_wlan = lambda _t: WLAN_OFF
        fallback = netblock.probe(use_cache=False)
        check("network: an inconclusive hint falls back to the detailed probe",
              fallback.get("kind") == netblock.FINE, str(fallback))
    finally:
        netblock._read_hint = _real_hint
        netblock._read_network, netblock._read_wlan = _real_net, _real_wlan
        netblock.invalidate()
    _live_hint = netblock._read_hint()
    check("network: GetNetworkConnectivityHint is readable here (or absent "
          "on older Windows)",
          _live_hint is None or (isinstance(_live_hint, dict)
                                 and int(_live_hint.get("level", -1))
                                 in range(6)),
          str(_live_hint))
    # invalidate() must clear BOTH the verdict cache and the blocked()
    # throttle; previously _LAST stayed fresh so a manual retry could keep
    # returning the old blocked answer for up to a minute.
    _saved_last = netblock._LAST["at"]
    _saved_cache = (netblock._CACHE["at"], netblock._CACHE["value"])
    try:
        with netblock._LOCK:
            netblock._LAST["at"] = time.monotonic()
            netblock._CACHE["at"] = time.monotonic()
            netblock._CACHE["value"] = {"kind": netblock.FINE,
                                        "why": "x", "action": ""}
        netblock.invalidate()
        _inv_ok = (netblock._LAST["at"] == 0.0
                   and netblock._CACHE["at"] == 0.0
                   and netblock._CACHE["value"] is None)
    finally:
        with netblock._LOCK:
            netblock._LAST["at"] = _saved_last
            netblock._CACHE["at"], netblock._CACHE["value"] = _saved_cache
    check("network: invalidate() resets both the cache and the throttle",
          _inv_ok, "")

    # ---- 8. THE DIAGNOSIS IS CACHED (never on the UI thread path) ------
    calls = []
    real_probe = fwblock._run_ps
    try:
        fwblock.invalidate()

        def _count(timeout):
            calls.append(1)
            return {"ok": True, "service": "Running", "profiles": ON,
                    "app_rules": [], "out_blocks": []}
        fwblock._run_ps = _count
        fwblock.probe(use_cache=False)
        fwblock.probe()
        fwblock.probe()
        check("firewall: the expensive probe is cached (1 run for 3 asks)",
              len(calls) == 1, f"{len(calls)} runs")
        fwblock.invalidate()
        fwblock.probe()
        check("firewall: invalidate() forces a fresh read after a fix",
              len(calls) == 2, f"{len(calls)} runs")
    finally:
        fwblock._run_ps = real_probe
        fwblock.invalidate()

    # ---- 8b. NATIVE NETWORK-CHANGE WATCHER + CACHE INVALIDATION --------
    import threading as _threading
    import types as _types
    _w = netblock.NetworkChangeWatcher()
    _started = _w.start()
    check("network: the native change watcher registers (Vista+/Win10 2004+)",
          isinstance(_started, bool)
          and (not _started or len(_w._handles) >= 1),
          f"started={_started} handles={len(_w._handles)}")
    import sys as _sys
    if _sys.platform == "win32":
        import ctypes as _ct
        _has_route = hasattr(_ct.WinDLL("iphlpapi"), "NotifyRouteChange2")
        check("network: route-change callback is registered when available",
              (not _has_route) or (not _started)
              or len(_w._handles) >= 2,
              f"has_route={_has_route} started={_started} "
              f"handles={len(_w._handles)}")
    _w.event.set()
    check("network: watcher wait() reports and clears a pending wake",
          _w.wait(0.01) is True and _w.wait(0.01) is False, "")
    _w.stop()
    _w.stop()   # idempotent, called from a non-callback thread
    check("network: watcher stop() is safe twice", True, "")

    _calls = []
    _closed = _threading.Event()

    class _FakeWatcher:
        def __init__(self):
            self.event = _threading.Event()
            self._first = True

        def wait(self, timeout):
            if self._first:
                self._first = False
                return True
            return self.event.wait(min(float(timeout), 0.05))

        def stop(self):
            pass

    _fake = _types.SimpleNamespace(
        _closing=_closed, _net_sig="dns:a|if:1",
        _NETCHECK_INTERVAL=5.0, _net_watcher=_FakeWatcher(),
        running=False, proxy=None,
        log=_types.SimpleNamespace(debug=lambda *a, **k: None,
                                   info=lambda *a, **k: None,
                                   ok=lambda *a, **k: None,
                                   warn=lambda *a, **k: None),
        _apply_network_change=lambda: _calls.append(1))
    _saved_sig, _saved_ident = (appmod.winproxy.network_signature,
                                appmod.winproxy.network_identity)
    try:
        appmod.winproxy.network_signature = lambda: "dns:b"
        appmod.winproxy.network_identity = lambda: "if:1"
        _t0 = time.monotonic()
        _th = _threading.Thread(
            target=appmod.App._network_watch_loop,
            args=(_fake,), daemon=True)
        _th.start()
        _deadline = time.monotonic() + 2.0
        while not _calls and time.monotonic() < _deadline:
            time.sleep(0.02)
        _elapsed = time.monotonic() - _t0
        _closed.set()
        _th.join(3)
    finally:
        appmod.winproxy.network_signature = _saved_sig
        appmod.winproxy.network_identity = _saved_ident
    check("network: the watcher wake runs the change check without waiting "
          "out the interval", bool(_calls) and _elapsed < 2.0,
          f"calls={len(_calls)} elapsed={_elapsed:.2f}s")

    with netblock._LOCK:
        netblock._CACHE["at"] = time.monotonic()
        netblock._CACHE["value"] = {"kind": netblock.CAPTIVE, "why": "stale",
                                    "action": ""}
        netblock._LAST["at"] = time.monotonic()
    import typing as _typing
    _app: _typing.Any = _types.SimpleNamespace(
        _link_probe_at=123.0, proxy=None, running=False,
        cfg=_types.SimpleNamespace(strat_memory={"a": 1}),
        log=_types.SimpleNamespace(debug=lambda *a, **k: None,
                                   ok=lambda *a, **k: None,
                                   info=lambda *a, **k: None))
    appmod.App._apply_network_change(_app)
    check("network: a network change invalidates the cached netblock verdict",
          netblock._CACHE["value"] is None
          and netblock._CACHE["at"] == 0.0
          and _app._link_probe_at is None, "")

    # ---- 9. THE PRODUCT PATHS USE THE DETECTION ------------------------
    note = inspect.getsource(appmod.App._local_block_note)
    check("updates: the worker asks for a LOCAL cause (firewall first)",
          "fwblock" in note and "netblock" in note
          and note.index("fwblock") < note.index("netblock"))
    worker = inspect.getsource(appmod.App._update_worker_impl)
    check("updates: a local cause OVERRIDES the socket symptom",
          "_local_block_note()" in worker and "net_note = local" in worker)
    # a retry must re-read the policy, not repeat the cached block: a user
    # who followed the advice ("allow HookIP ... then check again") saw the
    # same verdict for up to 5 minutes
    cu = inspect.getsource(appmod.App.check_updates)
    check("firewall: an explicit update retry invalidates the cached verdict",
          "if manual:" in cu and "fwblock.invalidate()" in cu)
    rd = inspect.getsource(appmod.App.run_diagnostics)
    check("firewall: re-running diagnostics invalidates the cached verdict",
          "fwblock.invalidate()" in rd)
    from hookip import diagupload as du
    report = inspect.getsource(du.DiagSender._send_direct)
    check("reports: the sender asks for a local cause too",
          "_local_block_note" in report)
    # a detected BLOCK must reach the user as a notification (they asked)
    alert = inspect.getsource(appmod.App._alert_local_block)
    check("firewall: a detected block notifies the user",
          "_toast(" in alert and "app_blocked" in alert)
    check("firewall: the notification is once per session per kind",
          "_block_alerts" in alert and "if kind in seen" in alert)
    res = inspect.getsource(appmod.App._update_result)
    check("firewall: the update path actually raises the alert",
          "_alert_local_block" in res)

    # ---- 10. THE VERDICT READS AS PLAIN ENGLISH IN THE REPORT ROW ------
    for kind, want in (("app_blocked", "firewall"),
                       ("captive", "sign-in"),
                       ("radio_off", "wi-fi"),
                       ("no_link", "no network"),
                       ("no_internet", "no internet")):
        txt = diagui.failure_text(
            {"last_error": f"{kind}: a cause \u2014 an action"})
        check(f"reports: a {kind} verdict is explained to the user",
              want in txt.lower(), txt[:70])

    # ---- 11. THE LIVE PROBES WORK ON THIS MACHINE (standard user) ------
    # No admin (rule 7): both probes must return a real verdict here, or
    # the feature is decorative. They are only READ - nothing is changed.
    t0 = time.monotonic()
    live_fw = fwblock.probe(use_cache=False)
    fw_ms = (time.monotonic() - t0) * 1000
    check("firewall: the live probe returns a verdict as a standard user",
          live_fw.get("kind") in (fwblock.OK, fwblock.APP_BLOCKED,
                                  fwblock.NO_RULE, fwblock.FIREWALL_OFF,
                                  fwblock.APP_ALLOWED,
                                  fwblock.UNKNOWN), str(live_fw.get("kind")))
    check("firewall: the live probe is fast enough to run off the UI thread",
          fw_ms < 5000, f"{fw_ms:.0f} ms")
    if live_fw.get("kind") != fwblock.UNKNOWN:
        check("firewall: the live probe read the real profiles",
              isinstance(live_fw.get("profiles"), dict)
              and bool(live_fw.get("profiles")), str(live_fw.get("profiles")))
        # THE COM DIRECTION ENUM, PINNED AGAINST THE OS ITSELF.
        # Windows: Direction 1 = INBOUND, 2 = OUTBOUND. The old script read
        # Direction 1 as outbound, so every real outbound app block was
        # missed and inbound block rules were blamed as outbound blocks.
        # Ask the OS for one real Inbound and one real Outbound rule, hand
        # both names to the probe as needles, and check the normalized
        # direction field (1 = outbound, 0 = inbound).
        import json as _json
        import subprocess as _sp
        _ps = (
            "$in = @(Get-NetFirewallRule -Direction Inbound -Action Allow "
            "-Enabled True -ErrorAction SilentlyContinue | "
            "Select-Object -First 12 -ExpandProperty DisplayName);"
            "$out = @(Get-NetFirewallRule -Direction Outbound -Action Allow "
            "-Enabled True -ErrorAction SilentlyContinue | "
            "Select-Object -First 12 -ExpandProperty DisplayName);"
            "@{in=$in; out=$out} | ConvertTo-Json -Compress"
        )
        _dirs = {}
        try:
            _p = _sp.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive",
                 "-Command", _ps], capture_output=True, text=True,
                timeout=45,
                creationflags=getattr(_sp, "CREATE_NO_WINDOW", 0))
            for _ln in reversed((_p.stdout or "").splitlines()):
                _ln = _ln.strip()
                if _ln.startswith("{"):
                    _dirs = _json.loads(_ln)
                    break
        except (OSError, ValueError, _sp.SubprocessError):
            _dirs = {}

        def _usable(names):
            for n in names or []:
                n = str(n or "").strip()
                if (len(n) >= 6 and not n.startswith("@")
                        and not any(c in n for c in '[]*?|"')):
                    return n
            return ""

        _in_name = _usable(_dirs.get("in"))
        _out_name = _usable(_dirs.get("out"))
        if _in_name and _out_name:
            _raw = fwblock._run_ps(30, needles=[_in_name, _out_name])
            _rules = _raw.get("app_rules") or []
            _in_set = {int(r.get("direction", -1))
                       for r in _rules if r.get("name") == _in_name}
            _out_set = {int(r.get("direction", -1))
                        for r in _rules if r.get("name") == _out_name}
            check("firewall: the probe normalizes COM Direction (inbound -> "
                  "0, outbound -> 1)",
                  _in_set == {0} and _out_set == {1},
                  f"in={sorted(_in_set)} out={sorted(_out_set)}")
            check("firewall: the live probe reports wildcard-program ALLOW "
                  "rules for the default-deny check",
                  isinstance(_raw.get("wild_allow"), list),
                  type(_raw.get("wild_allow")).__name__)
        else:
            check("firewall: the probe normalizes COM Direction (inbound -> "
                  "0, outbound -> 1)", False,
                  "SKIP: the OS reported no usable rule names to probe")
    t0 = time.monotonic()
    live_nb = netblock.probe(use_cache=False)
    nb_ms = (time.monotonic() - t0) * 1000
    check("network: the live probe returns a verdict as a standard user",
          live_nb.get("kind") in (netblock.FINE, netblock.NO_INTERNET,
                                  netblock.CAPTIVE, netblock.RADIO_OFF,
                                  netblock.NO_LINK, netblock.UNKNOWN),
          str(live_nb.get("kind")))
    check("network: the live probe is fast enough to run off the UI thread",
          nb_ms < 5000, f"{nb_ms:.0f} ms")

    total = len(RESULTS)
    good = sum(1 for _n, ok_ in RESULTS if ok_)
    print(f"Summary: {good}/{total} passed", flush=True)
    return 0 if good == total else 1


if __name__ == "__main__":
    sys.exit(main())
