"""Can THIS app get onto the network at all - and who is stopping it?

WHY THIS EXISTS. The user's report: "users claim HookIP did not detecting
that if any firewall or system firewall block exactly app. it needs improve
detect that could block network or wifi for using this app."

HookIP needs the network for exactly two things (GitHub updates, anonymous
reports), and both used to fail with a sentence about the CONNECTION while
the real blocker was on this machine: a Windows Firewall outbound BLOCK rule
for HookIP.exe, a third-party firewall in "block everything new" mode, or a
network that the OS itself marks as filtered/limited. A user cannot fix any
of that by restarting their router - so the app must name it.

EVERYTHING HERE IS MEASURED, NOT GUESSED (standard user, no admin - the
product promise):
  - `netsh advfirewall show allprofiles state` ....... ~80 ms, profiles only
  - COM `HNetCfg.FwPolicy2` (PowerShell, one call) ... ~410 ms, reads all
    526 rules AND every profile's enabled state, as a standard user
  - `Get-NetFirewallApplicationFilter` ................ ~1150-1300 ms, too slow
  - `netsh ... show rule program=<path>` .............. DOES NOT EXIST
    ("'program' is not a valid argument for this command") - the rule table
    can only be dumped wholesale (126 KB), so per-app matching is done on the
    COM rule list instead.
  - NOR can it guess the COM enum. Direction is 1 = INBOUND, 2 = OUTBOUND
    (NET_FW_RULE_DIR_IN / NET_FW_RULE_DIR_OUT); Action is 0 = BLOCK,
    1 = ALLOW. The exact shape Windows uses when a user clicks "Block" on
    the firewall prompt for an app is Action=0, Direction=2 (OUTBOUND),
    Enabled=True. Reading Direction 1 as outbound made the probe miss
    every real app block and blame inbound rules instead - the PowerShell
    script normalizes the value to 1 = outbound, 0 = inbound for everything
    below, and a live check pins it against the OS's own rule table. This
    machine currently has 0 block rules, which is also why the "no rule"
    answer must mean NO RULE, never "not blocked".

The result is a plain verdict for the UI, and it is CPU-cheap because the
expensive half is cached: a firewall policy does not change between two
update checks, and re-reading it every 30 minutes is fine while re-reading
it on every send is not.
"""
import json
import os
import subprocess
import sys
import threading
import time
from typing import Any

CREATE_NO_WINDOW = 0x08000000
# Windows firewall profile ids (NET_FW_PROFILE2_*)
PROFILE_NAMES = {1: "Domain", 2: "Private", 4: "Public"}

# nothing found that blocks us
OK = "ok"
# our own executable is blocked by a rule (the worst: nothing else helps)
APP_BLOCKED = "app_blocked"
# the firewall is on but has no rule for us - could prompt, not a block
NO_RULE = "no_rule"
# every profile is OFF: the firewall cannot be the reason
FIREWALL_OFF = "firewall_off"
# could not ask (no PowerShell, policy, AV locked the API)
UNKNOWN = "unknown"
# The firewall blocks outbound connections by default, and an ALLOW rule
# for this app (or the explicit allow default) covers HookIP.
APP_ALLOWED = "app_allowed"

_LOCK = threading.Lock()
_CACHE = {"at": 0.0, "value": None}
_TTL = 300.0            # 5 min: policy changes are rare, a probe is 0.4 s


def _stage3_call(name, *args):
    """Call an optional Rust stage-3 helper; None means use the Python path."""
    try:
        from . import rustcore
        if rustcore.available():
            fn = getattr(rustcore, name, None)
            if fn is not None:
                return fn(*args)
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return None

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$out = @{ ok = $false; service = ''; profiles = @{}; app_rules = @();
          out_blocks = @(); error = ''; current = 0; default_out = @{};
          wild_allow = @(); me = '' }
try {
  $svc = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
  if ($svc) { $out.service = [string]$svc.Status }
  try { $out.me = [string]([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { $out.me = '' }
  $fw = New-Object -ComObject HNetCfg.FwPolicy2
  # ACTIVE PROFILE BITMASK: a rule created only for the Public profile
  # does not block a Domain/Private connection. Without this an inactive
  # profile's rule was reported as blocking the app right now.
  try { $out.current = [int]$fw.CurrentProfileTypes } catch { $out.current = 0 }
  foreach ($t in 1,2,4) { $out.profiles["$t"] = [bool]$fw.FirewallEnabled($t) }
  # DEFAULT OUTBOUND POLICY, per profile: 0 = BLOCK, 1 = ALLOW. A hardened
  # or corporate PC blocks outbound by default and lists the allowed apps
  # as rules; HookIP then fails with NO rule mentioning it as a "block"
  # rule. DefaultOutboundAction is a PARAMETERIZED property (profile arg).
  foreach ($t in 1,2,4) {
    try { $out.default_out["$t"] = [int]$fw.DefaultOutboundAction($t) } catch {}
  }
  $needles = @($env:HOOKIP_FW_NEEDLES -split '\|' | Where-Object { $_ })
  foreach ($r in $fw.Rules) {
    if (-not $r.Enabled) { continue }
    $app = ''
    try { $app = [string]$r.ApplicationName } catch { $app = '' }
    # COM ENUMS (do not guess): Direction 1 = INBOUND, 2 = OUTBOUND;
    # Action 0 = BLOCK, 1 = ALLOW. The old script read Direction 1 as
    # outbound, so every real OUTBOUND block rule was missed and every
    # INBOUND block rule was blamed as an outbound block. `direction` in
    # the JSON is normalized to 1 = outbound, 0 = inbound (the convention
    # the Python side and its tests use).
    $rdir = 0
    try { if ([int]$r.Direction -eq 2) { $rdir = 1 } } catch { $rdir = 0 }
    $ract = 1
    try { $ract = [int]$r.Action } catch { $ract = 1 }
    # outbound BLOCK rules from another product: the rule's Profiles
    # bitmask travels with the entry so a Public-only rule on a Domain
    # network is not reported as another product filtering the
    # connection right now.
    if ($rdir -eq 1 -and $ract -eq 0) {
      $out.out_blocks += ($r.Name + ' :: ' + $app + ' :: p=' + [string]$r.Profiles)
    }
    $hit = $false
    foreach ($n in $needles) {
      if ($n -and ($r.Name -like "*$n*" -or $app -like "*$n*")) { $hit = $true }
    }
    # A wildcard-program outbound ALLOW rule (ApplicationName empty/"*"):
    # under a default-BLOCK outbound policy it can be what lets HookIP's
    # HTTPS out, so the verdict must not claim a block while one covers
    # TCP/443. Collected separately: it is not an "app rule". A rule with
    # LocalUserOwner set belongs to ONE user (Windows 11 per-user rules);
    # the owner SID travels with the entry so another user's rule is not
    # counted for us.
    $owner = ''
    try { $owner = [string]$r.LocalUserOwner } catch { $owner = '' }
    $is_wild_allow = ($rdir -eq 1 -and $ract -eq 1 -and ($app -eq '' -or $app -eq '*'))
    if ($hit -or $is_wild_allow) {
      $proto = 256; $rports = ''; $lports = ''; $raddr = ''; $svcname = ''
      try { $proto = [int]$r.Protocol } catch { $proto = 256 }
      try { $rports = [string]$r.RemotePorts } catch { $rports = '' }
      try { $lports = [string]$r.LocalPorts } catch { $lports = '' }
      try { $raddr = [string]$r.RemoteAddresses } catch { $raddr = '' }
      try { $svcname = [string]$r.ServiceName } catch { $svcname = '' }
      if ($hit) {
        $out.app_rules += @{ name = [string]$r.Name;
                             app = $app;
                             direction = $rdir;
                             action = $ract;
                             enabled = [bool]$r.Enabled;
                             profiles = [string]$r.Profiles;
                             protocol = $proto;
                             remote_ports = $rports;
                             local_ports = $lports;
                             remote_addr = $raddr;
                             service_name = $svcname }
      }
      if ($is_wild_allow) {
        $out.wild_allow += @{ name = [string]$r.Name;
                              enabled = [bool]$r.Enabled;
                              profiles = [string]$r.Profiles;
                              protocol = $proto;
                              remote_ports = $rports;
                              local_ports = $lports;
                              remote_addr = $raddr;
                              service_name = $svcname;
                              owner = $owner }
      }
    }
  }
  $out.ok = $true
} catch { $out.error = [string]$_.Exception.Message }
$out | ConvertTo-Json -Compress -Depth 4
"""


def _rule_profile_hit_py(rule, active_mask):
    """Does `rule` apply to the ACTIVE network profile(s)?

    True when the active mask is unknown (0) - conservative, the old
    behavior - or when the rule's Profiles bitmask intersects it.
    A rule stored only for the Public profile must not be reported as
    blocking the connection while the PC is on Domain/Private.
    """
    if not active_mask:
        return True
    try:
        rp = int(str(rule.get("profiles") or "").strip() or "0")
    except (TypeError, ValueError):
        return True
    if rp <= 0:
        return True
    try:
        return bool(rp & int(active_mask))
    except (TypeError, ValueError):
        return True


def _rule_profile_hit(rule, active_mask):
    if isinstance(rule, dict) and isinstance(active_mask, int):
        try:
            raw = str(rule.get("profiles") or "").strip()
        except Exception:      # noqa: BLE001
            raw = None
        if (raw is not None and raw.isascii() and "_" not in raw
                and -(1 << 31) <= active_mask < (1 << 31)):
            got = _stage3_call("fw_rule_profile_hit", raw, active_mask)
            if got is not None:
                return got
    return _rule_profile_hit_py(rule, active_mask)


def _rule_scope_py(rule):
    """A rule's traffic filter as text, or '' when it blocks ALL traffic.

    Protocol 256 (ANY) with wildcard/empty ports, addresses and service is
    the "block this app" rule the Windows Firewall prompt creates; anything
    narrower (e.g. UDP only, one remote port) drops only matching traffic
    and must not be described as 'every update check and report is
    dropped'."""
    try:
        raw_p = rule.get("protocol", 256)
        proto = 256 if raw_p in (None, "") else int(raw_p)
    except (TypeError, ValueError):
        proto = 256

    def _wild(v):
        return str(v or "").strip() in ("", "*")

    parts = []
    if proto != 256:
        pname = {1: "ICMPv4", 6: "TCP", 17: "UDP",
                 58: "ICMPv6"}.get(proto, f"protocol {proto}")
        parts.append(pname)
    for key, label in (("remote_ports", "remote port"),
                       ("local_ports", "local port"),
                       ("remote_addr", "remote address")):
        v = str(rule.get(key) or "").strip()
        if not _wild(v):
            parts.append(f"{label} {v}")
    svc = str(rule.get("service_name") or "").strip()
    if not _wild(svc):
        parts.append(f"service {svc}")
    return ", ".join(parts)


def _rule_scope_fields(rule):
    """Protocol text + the four ruled fields, or None for Python fallback."""
    if not isinstance(rule, dict):
        return None
    try:
        raw_p = rule.get("protocol", 256)
        if raw_p is None or raw_p == "":
            proto = ""
        elif isinstance(raw_p, bool):
            proto = "1" if raw_p else "0"
        elif isinstance(raw_p, int):
            proto = str(raw_p)
        elif isinstance(raw_p, str) and raw_p.isascii() and "_" not in raw_p:
            proto = raw_p
        else:
            return None
        fields = [str(rule.get(k) or "") for k in
                  ("remote_ports", "local_ports", "remote_addr",
                   "service_name")]
    except Exception:      # noqa: BLE001
        return None
    if not all(v.isascii() for v in fields):
        return None
    return (proto, *fields)


def _rule_scope(rule):
    fields = _rule_scope_fields(rule)
    if fields is not None:
        got = _stage3_call("fw_rule_scope", *fields)
        if got is not None:
            return got
    return _rule_scope_py(rule)


def _port_scope_has_py(raw, port):
    """Does a Windows Firewall port field ('443', '80,443', '400-500')
    cover `port`? Wildcards and unparseable text count as covering (a
    false BLOCK verdict is worse than a missing one)."""
    v = str(raw or "").strip()
    if v in ("", "*"):
        return True
    for part in v.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                if int(lo) <= port <= int(hi):
                    return True
            except ValueError:
                return True
        else:
            try:
                if int(part) == port:
                    return True
            except ValueError:
                return True
    return False


def _port_scope_has(raw, port):
    if (isinstance(port, int) and not isinstance(port, bool)
            and -(1 << 31) <= port < (1 << 31)
            and (raw is None or isinstance(raw, str))):
        text = "" if raw is None else raw
        if text.isascii() and "_" not in text:
            got = _stage3_call("fw_port_scope_has", text, port)
            if got is not None:
                return got
    return _port_scope_has_py(raw, port)


def _allow_covers_py(rule):
    """True when an outbound ALLOW rule plausibly carries HookIP's HTTPS.

    Only used under a default-BLOCK outbound policy: there an allow rule
    is what lets the app out, and a rule limited to UDP, to port 80 or to
    one local port does NOT carry a TCP/443 CONNECT to GitHub or the
    report host. Anything uncertain counts as covering, so the verdict is
    never a false BLOCK."""
    try:
        raw_p = rule.get("protocol", 256)
        proto = 256 if raw_p in (None, "") else int(raw_p)
    except (TypeError, ValueError):
        proto = 256
    if proto not in (256, 6):          # ANY or TCP only
        return False
    if not _port_scope_has(rule.get("remote_ports"), 443):
        return False
    # HookIP dials from an ephemeral local port: a rule pinned to one
    # local port cannot be assumed to cover it.
    lp = str(rule.get("local_ports") or "").strip()
    if lp not in ("", "*"):
        return False
    ra = str(rule.get("remote_addr") or "").strip()
    if ra not in ("", "*", "0.0.0.0/0", "::/0"):
        return False                    # a list of specific hosts only
    svc = str(rule.get("service_name") or "").strip()
    if svc not in ("", "*"):
        return False
    return True


def _allow_covers(rule):
    fields = _rule_scope_fields(rule)
    if fields is not None:
        got = _stage3_call("fw_allow_covers", *fields)
        if got is not None:
            return got
    return _allow_covers_py(rule)


def _out_block_on_active_py(entry, active_mask):
    """Does an `out_blocks` entry apply to the ACTIVE profile(s)?

    The PowerShell script appends ' :: p=<Profiles bitmask>' to each
    entry. Entries without the suffix (a hand-built entry, an older
    reply) are kept: the message is hedged advice, not a verdict."""
    s = str(entry or "")
    if " :: p=" not in s:
        return True
    tail = s.rsplit(" :: p=", 1)[1].strip()
    try:
        rp = int(tail)
    except ValueError:
        return True
    if not active_mask or rp <= 0:
        return True
    try:
        return bool(rp & int(active_mask))
    except (TypeError, ValueError):
        return True


def _out_block_on_active(entry, active_mask):
    if ((entry is None or isinstance(entry, str))
            and isinstance(active_mask, int)
            and -(1 << 31) <= active_mask < (1 << 31)):
        text = "" if entry is None else entry
        got = _stage3_call("fw_out_block_on_active", text, active_mask)
        if got is not None:
            return got
    return _out_block_on_active_py(entry, active_mask)


def _is_python_exe_py(path):
    """True for a Python interpreter (or the py launcher), not a frozen app.

    Covers python.exe, pythonw.exe, python3.exe, python3.13.exe, ... and
    py.exe: a source run's executable is always one of these, and a rule
    for the interpreter is not a per-exe rule for HookIP."""
    base = os.path.basename(str(path or "")).lower()
    return base == "py.exe" or (base.startswith("python")
                                and base.endswith(".exe"))


def _is_python_exe(path):
    if path is None or (isinstance(path, str) and path.isascii()):
        text = "" if path is None else path
        got = _stage3_call("fw_is_python_exe", text)
        if got is not None:
            return got
    return _is_python_exe_py(path)


def _our_exe():
    """Absolute path of the HookIP executable, or '' in a source run.

    A source run's executable is a Python interpreter: Windows prompts
    for it, never for the .py launcher, so there is no per-exe path to
    compare and the caller keeps the probe's needle match.
    """
    try:
        exe = os.path.abspath(sys.executable or "")
    except Exception:      # noqa: BLE001 - a probe must never raise
        return ""
    if _is_python_exe(exe):
        return ""
    return exe


def _ps_quote_py(value):
    """Single-quoted PowerShell literal (safe for $, spaces, quotes)."""
    return "'" + str(value or "").replace("'", "''") + "'"


def _ps_quote(value):
    if value is None or isinstance(value, str):
        text = "" if value is None else value
        got = _stage3_call("fw_ps_quote", text)
        if got is not None:
            return got
    return _ps_quote_py(value)


def _firewall_admin_commands(rule_names=(), need_allow=False):
    """Exact OPTIONAL admin commands for the detected firewall rule.

    Zero-admin promise: this is only a copy-paste diagnostic for a user
    who chooses to fix a machine-wide rule themselves; HookIP never runs
    an elevated command and never needs one to work.
    """
    try:
        exe = _our_exe() or r"C:\path\to\HookIP.exe"
        cmds = []
        for name in list(rule_names or ())[:2]:
            if str(name or "").strip():
                cmds.append("Remove-NetFirewallRule -DisplayName "
                            + _ps_quote(name))
        if need_allow or cmds:
            cmds.append(
                "New-NetFirewallRule -DisplayName 'HookIP' "
                "-Direction Outbound -Program " + _ps_quote(exe)
                + " -Action Allow")
        return ("Run in an administrator PowerShell (optional; HookIP "
                "never runs this itself): " + "; ".join(cmds))
    except Exception:      # noqa: BLE001 - advice must never break a probe
        return ""


def _rule_hits_exe(rule):
    """Does a rule's program filter point at THIS copy of HookIP?

    WINDOWS MATCHES A PROGRAM RULE BY ITS EXACT PATH. The probe accepts a
    rule into `app_rules` when its NAME or its program path contains a
    needle ("HookIP"), so a rule for ANOTHER copy (an old download, the
    _x64 twin while a renamed exe runs) or a rule merely NAMED after the
    app for a different program must not become an APP_BLOCKED verdict
    for the copy that is running. A rule with no program applies to every
    program and still counts. A source run has no frozen exe to compare
    against, so the probe's match stands."""
    our = _our_exe()
    if not our:
        return True
    app = str(rule.get("app") or "").strip().strip('"')
    if not app:
        return True
    try:
        a = os.path.normcase(os.path.normpath(app))
        e = os.path.normcase(os.path.normpath(our))
    except (TypeError, ValueError):
        return True
    if a == e:
        return True
    try:
        if (os.path.exists(app) and os.path.exists(our)
                and os.path.samefile(app, our)):
            return True
    except (OSError, ValueError, AttributeError):
        pass
    return False


def _exe_needles():
    """The strings a firewall rule could carry for THIS app.

    A rule stores whatever the user accepted: the full path of the exe from
    the "Windows Security Alert" prompt, or the folder a MSI created. Both
    spellings are matched, case-insensitively, by PowerShell -like.
    """
    names = ["HookIP"]
    try:
        exe = os.path.abspath(sys.executable or "")
        if not _is_python_exe(exe):
            names.insert(0, exe)          # the real frozen build
        # A RULE STORES AN EXECUTABLE. `sys.argv[0]` under `python -c` is
        # "-c" and under a script it is a .py the firewall cannot launch,
        # so only a real .exe may become a needle - otherwise a needle like
        # "HookIP\-c" can never match and the query silently proves nothing.
        argv0 = os.path.abspath(sys.argv[0] or "")
        if argv0.lower().endswith((".exe", ".com")) and os.path.isabs(argv0):
            names.append(argv0)
    except Exception:      # noqa: BLE001 - a probe must never raise
        pass
    # the launcher scripts a source install runs as (run_hookip.pyw etc.)
    try:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for cand in ("run_hookip.py", "run_hookip.pyw", "HookIP.pyw"):
            p = os.path.join(root, cand)
            if os.path.isfile(p):
                names.append(p)
    except Exception:      # noqa: BLE001
        pass
    # de-duplicate, keep order, drop empty
    out = []
    for n in names:
        n = (n or "").strip()
        if n and n not in out:
            out.append(n)
    return out[:4]


def probe(timeout=25.0, use_cache=True):
    """One dict describing the host firewall, with a plain-English verdict.

    Keys: kind, blocked, why, action, service, profiles ({"Domain": True}),
    app_rules (list of the rules that mention us), out_blocks (other
    outbound BLOCK rules, i.e. a third-party product is filtering apps).
    """
    with _LOCK:
        cached = _CACHE["value"]
        fresh = cached is not None and (time.monotonic() - _CACHE["at"]
                                        < _TTL)
        # TAKE THE COPY UNDER THE LOCK. The freshness test ran under it,
        # but the copy ran AFTER the lock was released: invalidate() in
        # between (a user fixing a rule while a tab reads the verdict)
        # left `cached` as None and dict(None) crashed the caller.
        hit = dict(cached) if (use_cache and fresh and cached is not None) \
            else None
    if hit is not None:
        return hit

    raw = _run_ps(timeout)
    value = _interpret(raw)
    with _LOCK:
        _CACHE["at"] = time.monotonic()
        _CACHE["value"] = value
    return dict(value)


def invalidate():
    """Forget the cached verdict (a user may have just fixed a rule)."""
    with _LOCK:
        _CACHE["value"] = None
        _CACHE["at"] = 0.0


def _run_ps(timeout, needles=None) -> dict[str, Any]:
    env = dict(os.environ)
    env["HOOKIP_FW_NEEDLES"] = "|".join(
        _exe_needles() if needles is None else needles)
    exe = None
    for cand in ("powershell.exe", "pwsh.exe"):
        try:
            exe = cand
            break
        except Exception:      # noqa: BLE001
            continue
    try:
        proc = subprocess.run(
            [exe or "powershell.exe", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", _PS_SCRIPT],
            capture_output=True, text=True, timeout=timeout,
            creationflags=CREATE_NO_WINDOW, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"_error": f"{type(exc).__name__}: {exc}"}
    text = (proc.stdout or "").strip()
    if not text:
        return {"_error": (proc.stderr or "no output").strip()[:200]}
    # the LAST line is the JSON object (PowerShell may warn above it)
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                break
    return {"_error": "unparseable reply: " + text[:200]}


def _interpret(raw):
    """(raw PowerShell dict) -> the verdict a UI row can show."""
    if not raw or raw.get("_error") or raw.get("error") or not raw.get("ok"):
        err = (raw or {}).get("_error") or (raw or {}).get("error") or ""
        return {
            "kind": UNKNOWN, "blocked": False, "service": "",
            "profiles": {}, "app_rules": [], "out_blocks": [],
            "why": "the firewall state could not be read"
                   + (f" ({str(err)[:90]})" if err else ""),
            "action": "",
        }
    profiles = {}
    for k, v in (raw.get("profiles") or {}).items():
        try:
            profiles[PROFILE_NAMES.get(int(k), str(k))] = bool(v)
        except (TypeError, ValueError):
            profiles[str(k)] = bool(v)
    service = str(raw.get("service") or "")
    app_rules = [r for r in (raw.get("app_rules") or []) if r]
    out_blocks = [str(b) for b in (raw.get("out_blocks") or []) if b]
    try:
        active_mask = int(raw.get("current") or 0)
    except (TypeError, ValueError):
        active_mask = 0
    default_out = {}
    for k, v in (raw.get("default_out") or {}).items():
        try:
            default_out[int(k)] = int(v)
        except (TypeError, ValueError):
            pass
    wild_allow = [r for r in (raw.get("wild_allow") or [])
                  if isinstance(r, dict)]
    me_sid = str(raw.get("me") or "")
    active_bits = [t for t in (1, 2, 4) if active_mask & t] or [1, 2, 4]

    # 0. THE FIREWALL IS OFF ON EVERY PROFILE THAT IS ACTIVE RIGHT NOW.
    # Rules are inert there: a BLOCK rule for HookIP on a profile whose
    # firewall is disabled cannot be why the connection fails, and the
    # old verdict called it APP_BLOCKED anyway. With an unknown active
    # profile stay conservative (any profile on => treat as on).
    fw_on_active = any(bool(profiles.get(PROFILE_NAMES.get(t, ""), True))
                       for t in active_bits)
    if not fw_on_active:
        on_names = [PROFILE_NAMES.get(t, str(t)) for t in active_bits]
        all_off = not any(profiles.values())
        why = ("the Windows Firewall is off on every profile"
               if all_off else
               "the Windows Firewall is off on the active profile ("
               + ", ".join(on_names) + ") - a rule for another profile "
               "cannot block HookIP right now")
        return {
            "kind": FIREWALL_OFF, "blocked": False, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks, "why": why, "action": "",
        }

    # 1. A RULE THAT BLOCKS OUR OWN EXE OUTBOUND ON THE ACTIVE PROFILE.
    # This is the answer the user asked for, and it is not a network
    # fault at all. Only rules whose Profiles bitmask includes the
    # ACTIVE profile count: a Public-only block rule does nothing while
    # the PC is on Domain/Private, and reporting it was a false positive.
    # Only rules whose program path IS this exe count either: a rule for
    # another copy (or one merely named after the app) does not apply.
    relevant = [r for r in app_rules if _rule_hits_exe(r)]
    blocking_shape = [r for r in relevant
                      if str(r.get("direction")) == "1"
                      and str(r.get("action")) == "0"
                      and r.get("enabled")]
    blocking = [r for r in blocking_shape
                if _rule_profile_hit(r, active_mask)]
    inactive = [r for r in blocking_shape if r not in blocking]
    if blocking:
        full = [r for r in blocking if not _rule_scope(r)]
        part = [r for r in blocking if _rule_scope(r)]
        if full:
            names = ", ".join(sorted({str(r.get("name") or "?")
                                     for r in full})[:3])
            why = ("Windows Firewall has an OUTBOUND BLOCK rule for this "
                   f"app ({names}), so every update check and report is "
                   "dropped on this PC before it leaves")
        else:
            names = ", ".join(sorted({str(r.get("name") or "?")
                                     for r in part})[:3])
            why = ("Windows Firewall has a SCOPED OUTBOUND BLOCK rule for "
                   f"this app ({names}; {_rule_scope(part[0])}) - it drops "
                   "only the traffic that matches that filter, which can "
                   "include HookIP's own HTTPS calls (updates and reports)")
        return {
            "kind": APP_BLOCKED, "blocked": True, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": why,
            "action": ("open Windows Security > Firewall & network "
                       "protection > Allow an app through firewall, find "
                       "HookIP and tick it (or delete that Block rule), "
                       "then check again. "
                       + _firewall_admin_commands(
                           sorted({str(r.get("name") or "HookIP")
                                   for r in blocking}), need_allow=False)),
        }

    # 1b. DEFAULT-DENY OUTBOUND: the firewall blocks every outbound
    # connection that matches no allow rule. Hardened and corporate PCs
    # use exactly this with an allow-list, so the restriction IS specific
    # to the app and there is NO BLOCK rule to find - the old verdict
    # then said "no rule mentions HookIP ... the cause is elsewhere",
    # which was wrong. The per-profile DefaultOutboundAction decides
    # (0 = BLOCK, 1 = ALLOW), read for the ACTIVE profile(s) only.
    denied = [t for t in active_bits if default_out.get(t) == 0]
    if denied:
        allow_shape = [r for r in relevant
                       if str(r.get("direction")) == "1"
                       and str(r.get("action")) == "1"
                       and r.get("enabled")
                       and _rule_profile_hit(r, active_mask)]
        covering = [r for r in allow_shape if _allow_covers(r)]
        # a wildcard-program ALLOW rule (ApplicationName empty/"*") that
        # covers TCP/443 lets HookIP out too: claiming a block while it
        # exists would be a false position.
        covering_wild = [r for r in wild_allow
                         if r.get("enabled", True)
                         and _rule_profile_hit(r, active_mask)
                         and _allow_covers(r)
                         and (not r.get("owner") or not me_sid
                              or str(r.get("owner")) == me_sid)]
        denied_names = ", ".join(PROFILE_NAMES.get(t, str(t))
                                 for t in denied)
        if covering or covering_wild:
            names = ", ".join(sorted({str(r.get("name") or "?")
                                     for r in (covering
                                               + covering_wild)})[:3])
            what = ("an ALLOW rule for this app"
                    if covering else "an ALLOW rule for all programs")
            return {
                "kind": APP_ALLOWED, "blocked": False,
                "service": service, "profiles": profiles,
                "app_rules": app_rules, "out_blocks": out_blocks,
                "why": ("Windows Firewall blocks outbound connections by "
                        f"default ({denied_names}), and {what} ({names}) "
                        "covers HookIP's HTTPS calls"),
                "action": "",
            }
        if allow_shape:
            names = ", ".join(sorted({str(r.get("name") or "?")
                                     for r in allow_shape})[:3])
            detail = (f"only a SCOPED ALLOW rule ({names}; "
                      f"{_rule_scope(allow_shape[0])}) exists, which does "
                      "not cover HookIP's HTTPS calls")
        else:
            detail = "no ALLOW rule names HookIP"
        return {
            "kind": APP_BLOCKED, "blocked": True, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": ("Windows Firewall is set to BLOCK OUTBOUND connections "
                    "that have no matching allow rule "
                    f"({denied_names}), and {detail} - every update check "
                    "and report is dropped on this PC before it leaves"),
            "action": ("open Windows Security > Firewall & network "
                       "protection > Allow an app through firewall, find "
                       "HookIP and tick it (or add an Outbound Allow rule "
                       "for HookIP.exe), then check again. "
                       + _firewall_admin_commands(need_allow=True)),
        }

    # 2. A THIRD-PARTY FILTER. Nobody else creates outbound BLOCK rules
    # through the Windows API, so another product is shaping traffic. It
    # is not proof against us, so the wording must stay honest. Only
    # rules for the ACTIVE profile count: a Public-only block rule on a
    # Domain network is not filtering the connection right now.
    active_blocks = [b for b in out_blocks
                     if _out_block_on_active(b, active_mask)]
    if active_blocks and not relevant:
        return {
            "kind": NO_RULE, "blocked": False, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": (f"Windows Firewall holds {len(active_blocks)} outbound "
                    "BLOCK rule(s) from another product, and none names "
                    "HookIP - if HookIP is still blocked, that product is "
                    "the one filtering it"),
            "action": ("check that product's app list for HookIP.exe and "
                       "set it to Allow / Ask"),
        }

    # 3. NOTHING POINTS AT US. Honest, and useful: the cause is elsewhere.
    # A rule that mentions HookIP and is not a block (an ALLOW rule) must
    # NOT be described as "no rule mentions HookIP" - the old text said
    # exactly that while the rule table named the app.
    on = [name for name, val in profiles.items() if val]
    allow_names = sorted({str(r.get("name") or "?") for r in relevant
                          if str(r.get("action")) == "1"})
    if allow_names:
        why = ("the Windows Firewall is on ("
               + (", ".join(on) if on else "unknown profiles")
               + ") and has ALLOW rule(s) mentioning HookIP ("
               + ", ".join(allow_names[:3]) + "); none of them blocks it")
    elif app_rules and not relevant:
        # rules mention "HookIP" but for a DIFFERENT program path: Windows
        # matches a program rule by its exact path, so they do not apply
        # to the copy that is running.
        names = ", ".join(sorted({str(r.get("name") or "?")
                                 for r in app_rules})[:3])
        why = ("the Windows Firewall is on ("
               + (", ".join(on) if on else "unknown profiles")
               + ") and holds rule(s) mentioning HookIP ("
               + names + ") for a DIFFERENT program path - Windows matches "
               "a program rule by its exact path, so they do not block the "
               "copy that is running")
    else:
        why = ("the Windows Firewall is on ("
               + (", ".join(on) if on else "unknown profiles")
               + ") but no rule mentions HookIP")
    if inactive:
        names = ", ".join(sorted({str(r.get("name") or "?")
                                 for r in inactive})[:3])
        why = ("no ACTIVE outbound BLOCK rule for this app; a BLOCK rule "
               f"({names}) exists only for a network profile that is not "
               "active right now, so it is not blocking HookIP")
    return {
        "kind": NO_RULE, "blocked": False, "service": service,
        "profiles": profiles, "app_rules": app_rules,
        "out_blocks": out_blocks,
        "why": why,
        "action": "",
    }


def service_running():
    """Cheap (/~80 ms) yes/no for the firewall SERVICE, no COM needed.

    Used by the Diagnostics page, which must not pay 400 ms for the full
    rule list when it only wants to say "the service is up".
    """
    try:
        proc = subprocess.run(
            ["sc", "query", "MpsSvc"], capture_output=True, text=True,
            timeout=10, creationflags=CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None
    text = ((proc.stdout or "") + (proc.stderr or "")).upper()
    if "RUNNING" in text:
        return True
    if "STOPPED" in text or "STOP_PENDING" in text:
        return False
    return None
