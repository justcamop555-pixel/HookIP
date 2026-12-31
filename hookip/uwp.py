"""UWP / Microsoft Store loopback isolation — detect it, never fix it.

Windows runs packaged (MSIX/AppContainer) apps inside a sandbox that cannot
open a connection to a loopback address. That is a real Windows behavior,
not a HookIP bug, and no proxy running as a normal user can change it:
the ONLY switch is 'CheckNetIsolation LoopbackExempt -a -n=<family name>',
which requires elevation (verified on this build: exit 5, "Error: Access
Denied, run the command as an administrator").

So the honest answer to "can a Store app go through HookIP?" is:

  * With the network level: YES, if that package is exempted from loopback
    isolation (an admin action, one time per package). The exemption is a
    property of the PACKAGE, so it persists across HookIP sessions and also
    lets the app use any other local proxy.
  * Without it: NO. The app cannot reach 127.0.0.1 by any means - a proxy
    on loopback is unreachable whether it is ours or a relay that re-forwards
    from another host, because the address is itself the blocked part.
    HookIP will not pretend otherwise, and it never asks for elevation.

What HookIP CAN do without admin is stop guessing: it reads the exemption
list and the installed packages, reads each package's manifest to tell a
real AppContainer app (isolated) from a full-trust desktop-bridge MSIX
package (NOT isolated — it follows the system proxy like any desktop app),
so the Diagnostics tab names only the apps Windows really holds out of
loopback, with the exact command an admin would run. This module is that
reading. It never writes: no command here mutates the exemption list
(`-a` / `-d` / `-c` / `-is` are never invoked).
"""

from __future__ import annotations

import os
import re
import subprocess

_CREATE_NO_WINDOW = 0x08000000

# The list is grouped as "[n] ---- Name: <family> / SID: <sid>". A machine
# with no exemptions prints the header and then a sentence instead of
# entries, so the parser must not assume at least one.
_NAME_RE = re.compile(r"^\s*Name:\s*(.+?)\s*$", re.IGNORECASE)

# An AppContainer SID always starts with this package prefix. It is how a
# 'Name:' line that is really a SID (one Windows build printed both) can
# be told apart from a family name.
_SID_PREFIX = "s-1-15-2-"


def _parse_exemptions_py(text):
    out = []
    seen = set()
    for line in str(text or "").splitlines():
        m = _NAME_RE.match(line)
        if not m:
            continue
        name = m.group(1).strip()
        if not name or name.lower().startswith(_SID_PREFIX):
            continue
        low = name.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append(name)
    return out


def parse_exemptions(text):
    """Family names from 'CheckNetIsolation LoopbackExempt -s' output.

    Accepts the real format ("    Name: <family>" inside a numbered
    block) and keeps only non-empty names, lowercased for comparison the
    way Get-AppxPackage reports them. A 'Name:' value that is a SID is
    skipped: it identifies the container, not the package, so it cannot be
    matched against an installed app. Rust serves the parser when available;
    the Python implementation stays as the permanent fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.uwp_parse_exemptions(text)
            if isinstance(got, list):
                return got
    except Exception:      # noqa: BLE001 - Rust core is optional
        pass
    return _parse_exemptions_py(text)


def _parse_packages_py(text):
    out = []
    seen = set()
    for line in str(text or "").splitlines():
        if "|" not in line:
            continue
        name, _, family = line.partition("|")
        name, family = name.strip(), family.strip()
        if not family:
            continue
        low = family.lower()
        if low in seen:
            continue
        seen.add(low)
        out.append((name or family, family))
    return out


def parse_packages(text):
    """(name, family) pairs from a line-based package listing.

    `text` is "Name|Family" per line (the shape `list_packages` writes),
    which keeps this parser testable without PowerShell. Rust serves it
    when available; Python stays as the fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.uwp_parse_packages(text)
            if isinstance(got, list):
                return got
    except Exception:      # noqa: BLE001
        pass
    return _parse_packages_py(text)


# Packages that ship WITH Windows. A package whose family starts with one of
# these prefixes is part of the OS (AccountssControl, Win32WebViewHost,
# Windows.ContentDeliveryManager, ...) and is not a Store app the user
# installed; everything else was published by somebody. Measured on this
# machine: of 115 non-exempted packages only 13 are third-party apps
# (Claude, MSTeams, UnityHub, RobloxGDK, ...), and naming "115 apps will
# bypass HookIP" would be a false-positive alarm about system runtime.
_OS_PREFIXES = ("microsoft.", "windows.", "microsoftcorporationii.",
                "microsoftwindows.")

# A package family name whose identity part is a bare GUID
# ('1527c705-...-54d4Bd6a0c89_cw5n1h2txyewy') is a framework/runtime
# identity, not a product name.
_GUID_HEAD = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$")


def _is_os_package_py(name, family=""):
    head = str(family or "").split("_", 1)[0].strip().lower()
    nm = str(name or "").strip().lower()
    for cand in (head, nm):
        if not cand:
            continue
        if _GUID_HEAD.match(cand):
            return True
        if any(cand.startswith(p) for p in _OS_PREFIXES):
            return True
    return False


def is_os_package(name, family=""):
    """True when the package ships with Windows rather than being a Store app.
    Rust serves the decision when available; Python remains the fallback."""
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.uwp_is_os_package(name, family)
            if isinstance(got, bool):
                return got
    except Exception:      # noqa: BLE001
        pass
    return _is_os_package_py(name, family)


def split_isolated(packages, exemptions):
    """(isolated, exempt) package lists of (label, family).

    `isolated` are the installed packages that would be BLOCKED from reaching
    a loopback proxy right now; `exempt` are the ones that can already use
    it. Matching is case-insensitive on the family name, because the list
    and Get-AppxPackage disagree on the case of hand-authored names
    (verified: the list holds 'microsoft.windowsstore_8wekyb3d8bbwe' while
    the package reports 'Microsoft.WindowsStore_8wekyb3d8bbwe').
    """
    have = {str(e).strip().lower() for e in (exemptions or []) if str(e).strip()}
    isolated, exempt = [], []
    for name, family in (packages or []):
        if not family:
            continue
        entry = (_describe(name, family), family)
        (exempt if str(family).strip().lower() in have
         else isolated).append(entry)
    return isolated, exempt


def _run(args, timeout):
    """Run a console command hidden, returning (ok, stdout).

    `ok` is False for a non-zero exit as well as a spawn failure: an
    'Error: Access Denied' from CheckNetIsolation used to come back as exit
    5 with a useful message on stdout, and reading that line as an
    exemption name would have reported one bogus exempted app.
    """
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
            # CheckNetIsolation refuses names as soon as the console code
            # page mangles them; read it as UTF-8/ANSI-agnostic text.
            errors="replace")
    except (OSError, subprocess.SubprocessError):
        return False, ""
    return (proc.returncode == 0), (proc.stdout or "") + (proc.stderr or "")


def list_exemptions(timeout=8.0):
    """Exempted package family names, or None when it cannot be read.

    None (not []) means "unknown": a failed query must never be reported as
    "0 apps exempted", which is the opposite claim. An 'Access Denied' (exit
    5) or a usage dump also returns None, so a refused query can never be
    read as an empty exemption list.
    """
    ok, text = _run(["checknetisolation", "LoopbackExempt", "-s"], timeout)
    if not ok:
        return None
    low = text.lower()
    # the tool prints either its list or an error/usage block; only the
    # first is an answer. An entry-less clean reply is a valid "none
    # exempted" on builds that simply omit the blocks.
    if "error:" in low or "usage:" in low or "invalid" in low:
        return None
    names = parse_exemptions(text)
    if not names and _SID_PREFIX in low:
        # LOCALIZED OUTPUT WITH ENTRIES: the AppContainer SID lines are
        # still there, but the 'Name:' label is translated, so
        # parse_exemptions() found nothing. Returning [] would claim
        # "0 apps exempted" on a machine that clearly has entries;
        # unknown is the honest answer.
        return None
    return names


def _describe_py(name, family):
    nm = str(name or "").strip()
    fam = str(family or "").strip()
    base = fam.split("_", 1)[0] if fam else ""
    looks_guid = bool(re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", nm))
    if not nm or looks_guid or "." not in nm:
        return base or nm
    return nm


def _describe(name, family):
    """A stable, human-meaningful label for a package.

    Get-AppxPackage reports many app packages whose Name is itself a
    GUID-shaped placeholder (e.g. '1527c705-839a-4832-9118-54d4Bd6a0c89'),
    which tells the user nothing. The manifest name from the package
    family (the part before '_') is the readable identity, and that part
    alone is also a valid CheckNetIsolation name on most builds.
    """
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.uwp_describe(name, family)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001
        pass
    return _describe_py(name, family)


def list_packages(timeout=25.0):
    """Installed non-framework packages as (name, family), or None.

    PowerShell's Appx provider is the only no-admin way to enumerate them,
    and it is genuinely slow on a fresh profile (measured 212 ms here,
    seconds on a cold machine), so the caller runs it off the UI thread.
    """
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "Get-AppxPackage | Where-Object { -not $_.IsFramework -and "
        "$_.PackageFamilyName } | ForEach-Object { "
        "'{0}|{1}' -f $_.Name, $_.PackageFamilyName }")
    ok, text = _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout)
    if not ok:
        return None
    return parse_packages(text)


def classify_families(families, timeout=25.0):
    """Manifest traits of installed package families, or None.

    Returns {lower_family: {"fulltrust": bool, "network": bool}} where:
      fulltrust - the manifest declares runFullTrust: a desktop-bridge MSIX
                  package, NOT AppContainer-isolated. Windows does not hold
                  it out of loopback, it reads the per-user system proxy
                  like any desktop program and therefore goes THROUGH
                  HookIP. Measured on this machine: 13 of the 14
                  third-party packages that Diagnostics used to list as
                  "NOT exempted ... will bypass HookIP" were runFullTrust
                  (MSTeams, OpenAI.Codex, Claude, Notepad++, Unity Hub,
                  Roblox, ...) - a false alarm.
      network   - the manifest declares an internet capability
                  (internetClient / internetClientServer /
                  privateNetworkClientServer). A non-fulltrust package
                  WITHOUT one (a theme pack, a font pack) can never use a
                  proxy at all, so naming it as a Store app held out of
                  HookIP is noise (measured: the one remaining package on
                  this machine is a deskthemepack with no capabilities).

    Reads Get-AppxPackageManifest for the listed families in ONE hidden
    PowerShell call; the families travel in an environment variable, so
    there is no quoting or command-line length problem. A package whose
    manifest could not be read is left out of the dict (callers treat it
    as unknown). Returns None when the probe could not run - callers must
    then say 'status unknown' instead of calling every package sandboxed.
    Best-effort: never raises, never writes.
    """
    fams = []
    seen = set()
    for f in (families or []):
        s = str(f or "").strip()
        low = s.lower()
        if not s or low in seen:
            continue
        if any(ch in s for ch in "\r\n\x00"):
            continue
        seen.add(low)
        fams.append(s)
    if not fams:
        return {}
    # Get-AppxPackage has no -PackageFamilyName parameter (verified: a
    # parameter-binding error aborts the whole script), so ONE enumeration
    # is filtered in memory; only the matching packages get a manifest
    # read. The families come back in the caller's own spelling.
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$want = @($env:HOOKIP_UWP_FAMILIES -split \"`n\" | "
        "Where-Object { $_ });"
        "$wantSet = @{};"
        "foreach ($w in $want) { $wantSet[$w.ToLower()] = $w };"
        "$found = @{};"
        "foreach ($p in @(Get-AppxPackage)) {"
        " $k = [string]$p.PackageFamilyName;"
        " if (-not $k) { continue };"
        " $lk = $k.ToLower();"
        " if (-not $wantSet.ContainsKey($lk)) { continue };"
        " if (-not $found.ContainsKey($lk)) { $found[$lk] = $p }"
        "};"
        "foreach ($lk in @($found.Keys)) {"
        " $p = $found[$lk];"
        " $m = $null;"
        " try { $m = Get-AppxPackageManifest -Package $p } catch { continue };"
        " if (-not $m) { continue };"
        " $names = @(@($m.Package.Capabilities.Capability) + "
        "@($m.Package.Capabilities.RestrictedCapability) | ForEach-Object "
        "{ [string]$_.Name });"
        " $ft = '0'; if ($names -contains 'runFullTrust') { $ft = '1' };"
        " $net = '0';"
        " if (($names -contains 'internetClient') -or "
        "($names -contains 'internetClientServer') -or "
        "($names -contains 'privateNetworkClientServer')) { $net = '1' };"
        " Write-Output ($wantSet[$lk] + '|' + $ft + '|' + $net)"
        "}")
    env = dict(os.environ)
    env["HOOKIP_UWP_FAMILIES"] = "\n".join(fams)
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             script],
            capture_output=True, text=True, timeout=timeout,
            creationflags=_CREATE_NO_WINDOW, errors="replace", env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out = {}
    for ln in (proc.stdout or "").splitlines():
        parts = ln.split("|")
        if len(parts) != 3 or not parts[0].strip():
            continue
        out[parts[0].strip().lower()] = {
            "fulltrust": parts[1].strip() == "1",
            "network": parts[2].strip() == "1"}
    return out


def _advice_py(family):
    Fam = str(family or "").strip()
    if not Fam:
        return ""
    return f"CheckNetIsolation LoopbackExempt -a -n={Fam}"


def advice(family):
    """The exact command an administrator would run for `family`.

    Spelled `-n=<package family name>`: on this build `-a -n <name>` is
    rejected as 'Invalid Parameters' and only the joined form works
    (verified), so the advice cannot be a command line that fails.
    """
    try:
        from . import rustcore
        if rustcore.available():
            got = rustcore.uwp_advice(family)
            if isinstance(got, str):
                return got
    except Exception:      # noqa: BLE001
        pass
    return _advice_py(family)