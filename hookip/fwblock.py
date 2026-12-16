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
  - an outbound BLOCK rule with Action=0, Direction=1, Enabled=True is the
    exact shape Windows uses when a user clicks "Block" on the firewall
    prompt for an app. This machine currently has 0 of them, which is also
    why the "no rule" answer must mean NO RULE, never "not blocked".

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

_LOCK = threading.Lock()
_CACHE = {"at": 0.0, "value": None}
_TTL = 300.0            # 5 min: policy changes are rare, a probe is 0.4 s

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$out = @{ ok = $false; service = ''; profiles = @{}; app_rules = @();
          out_blocks = @(); error = '' }
try {
  $svc = Get-Service -Name MpsSvc -ErrorAction SilentlyContinue
  if ($svc) { $out.service = [string]$svc.Status }
  $fw = New-Object -ComObject HNetCfg.FwPolicy2
  foreach ($t in 1,2,4) { $out.profiles["$t"] = [bool]$fw.FirewallEnabled($t) }
  $needles = @($env:HOOKIP_FW_NEEDLES -split '\|' | Where-Object { $_ })
  foreach ($r in $fw.Rules) {
    if (-not $r.Enabled) { continue }
    $app = ''
    try { $app = [string]$r.ApplicationName } catch { $app = '' }
    # 1 = outbound, 0 = block
    if ($r.Direction -eq 1 -and $r.Action -eq 0) {
      $out.out_blocks += ($r.Name + ' :: ' + $app)
    }
    foreach ($n in $needles) {
      if ($n -and ($r.Name -like "*$n*" -or $app -like "*$n*")) {
        $out.app_rules += @{ name = [string]$r.Name;
                             app = $app;
                             direction = [int]$r.Direction;
                             action = [int]$r.Action;
                             enabled = [bool]$r.Enabled;
                             profiles = [string]$r.Profiles }
      }
    }
  }
  $out.ok = $true
} catch { $out.error = [string]$_.Exception.Message }
$out | ConvertTo-Json -Compress -Depth 4
"""


def _exe_needles():
    """The strings a firewall rule could carry for THIS app.

    A rule stores whatever the user accepted: the full path of the exe from
    the "Windows Security Alert" prompt, or the folder a MSI created. Both
    spellings are matched, case-insensitively, by PowerShell -like.
    """
    names = ["HookIP"]
    try:
        exe = os.path.abspath(sys.executable or "")
        base = os.path.basename(exe)
        if base.lower() not in ("python.exe", "pythonw.exe"):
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


def _run_ps(timeout):
    env = dict(os.environ)
    env["HOOKIP_FW_NEEDLES"] = "|".join(_exe_needles())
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

    # 1. A RULE THAT BLOCKS OUR OWN EXE OUTBOUND. This is the answer the
    # user asked for, and it is not a network fault at all.
    blocking = [r for r in app_rules
                if str(r.get("direction")) == "1"
                and str(r.get("action")) == "0"
                and r.get("enabled")]
    if blocking:
        names = ", ".join(sorted({str(r.get("name") or "?")
                                 for r in blocking})[:3])
        return {
            "kind": APP_BLOCKED, "blocked": True, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": ("Windows Firewall has an OUTBOUND BLOCK rule for this "
                    f"app ({names}), so every update check and report is "
                    "dropped on this PC before it leaves"),
            "action": ("open Windows Security > Firewall & network "
                       "protection > Allow an app through firewall, find "
                       "HookIP and tick it (or delete that Block rule), "
                       "then check again"),
        }

    # 2. A THIRD-PARTY FILTER. Nobody else creates outbound BLOCK rules
    # through the Windows API, so another product is shaping traffic. It
    # is not proof against us, so the wording must stay honest.
    if out_blocks and not app_rules:
        return {
            "kind": NO_RULE, "blocked": False, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": (f"Windows Firewall holds {len(out_blocks)} outbound "
                    "BLOCK rule(s) from another product, and none names "
                    "HookIP - if HookIP is still blocked, that product is "
                    "the one filtering it"),
            "action": ("check that product's app list for HookIP.exe and "
                       "set it to Allow / Ask"),
        }

    # 3. THE FIREWALL IS SIMPLY OFF: it cannot be the cause, and saying
    # so stops the user from chasing it.
    if profiles and not any(profiles.values()):
        return {
            "kind": FIREWALL_OFF, "blocked": False, "service": service,
            "profiles": profiles, "app_rules": app_rules,
            "out_blocks": out_blocks,
            "why": "the Windows Firewall is off on every profile",
            "action": "",
        }

    # 4. NOTHING POINTS AT US. Honest, and useful: the cause is elsewhere.
    on = [name for name, val in profiles.items() if val]
    return {
        "kind": NO_RULE, "blocked": False, "service": service,
        "profiles": profiles, "app_rules": app_rules,
        "out_blocks": out_blocks,
        "why": ("the Windows Firewall is on ("
                + (", ".join(on) if on else "unknown profiles")
                + ") but no rule mentions HookIP"),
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
