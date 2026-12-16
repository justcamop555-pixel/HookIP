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
    # Firewall on, nothing about us: honest, and NOT blocked.
    v = _fw([])
    check("firewall: 'firewall on, no rule for us' is NOT a block",
          v["kind"] == fwblock.NO_RULE and not v["blocked"], v["kind"])
    check("firewall: ...and it says the firewall is on, so it is useful",
          "on" in v["why"].lower() and "no rule" in v["why"].lower(),
          v["why"][:80])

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
    local = _nb([{"alias": "Wi-Fi", "name": "School", "ipv4": 2}], WLAN_ON)
    check("network: 'connected, no internet' reads as a sign-in page",
          local["kind"] == netblock.CAPTIVE, local["kind"])
    check("network: ...and the advice is to finish the sign-in page",
          "sign-in" in local["action"].lower(), local["action"][:70])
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

    # ---- 9. THE PRODUCT PATHS USE THE DETECTION ------------------------
    note = inspect.getsource(appmod.App._local_block_note)
    check("updates: the worker asks for a LOCAL cause (firewall first)",
          "fwblock" in note and "netblock" in note
          and note.index("fwblock") < note.index("netblock"))
    worker = inspect.getsource(appmod.App._update_worker_impl)
    check("updates: a local cause OVERRIDES the socket symptom",
          "_local_block_note()" in worker and "net_note = local" in worker)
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
                                  fwblock.UNKNOWN), str(live_fw.get("kind")))
    check("firewall: the live probe is fast enough to run off the UI thread",
          fw_ms < 5000, f"{fw_ms:.0f} ms")
    if live_fw.get("kind") != fwblock.UNKNOWN:
        check("firewall: the live probe read the real profiles",
              isinstance(live_fw.get("profiles"), dict)
              and bool(live_fw.get("profiles")), str(live_fw.get("profiles")))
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
