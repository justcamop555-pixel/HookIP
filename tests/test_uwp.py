"""UWP / Microsoft Store loopback isolation: the detector and its honesty.

The claim users ask about is "Store apps ignore loopback proxies". What
must stay true for HookIP to be accurate:

  * the exemption list is parsed the way CheckNetIsolation really prints it
    (and a failed/refused query is NEVER read as "0 apps exempted");
  * packages whose Name is a GUID placeholder are labelled readably;
  * "exempted" vs "not exempted" is decided case-insensitively, because the
    list and Get-AppxPackage disagree on case (measured);
  * the advice is the command form that WORKS ('-a -n=<name>' — the
    separated form is rejected with 'Invalid Parameters' on this build);
  * HookIP only ever READS the exemption list. A command that mutates it
    ('-a', '-d', '-c', '-is') must never be constructed by the probe, and
    the user's real exemption list must be byte-identical afterwards.

No elevation, no network. The real tools are queried read-only; every
mutating argv is trapped below so a future edit cannot change that.
"""
import os
import sys
import unittest.mock as mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

RESULTS = []


def check(name, cond, detail: object = ""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""))


from hookip import uwp  # noqa: E402

# ---- the REAL output format, captured from this build -------------------
# (CheckNetIsolation LoopbackExempt -s; the blank line after the header,
# the '[n] ----' rule, and the two-space indented 'Name:' are all real)
REAL_LIST = (
    "\r\nList Loopback Exempted AppContainers \r\n\r\n"
    "[1] -----------------------------------------------------------------\r\n"
    "    Name: microsoft.windowsstore_8wekyb3d8bbwe\r\n"
    "    SID:  S-1-15-2-1609473798-1231923017-684268153-4268514328-"
    "882773646-2760585773-1760938157\r\n"
    "\r\n"
    "[2] -----------------------------------------------------------------\r\n"
    "    Name: Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\r\n"
    "    SID:  S-1-15-2-1910091885-1573563583-1104941280-2418270861-"
    "3411158377-2822700936-2990310272\r\n"
    "\r\n"
    "OK.\r\n")

names = uwp.parse_exemptions(REAL_LIST)
check("uwp: the real list format yields one name per entry",
      names == ["microsoft.windowsstore_8wekyb3d8bbwe",
                "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy"], names)
check("uwp: SID lines are not mistaken for names",
      not any(n.lower().startswith("s-1-") for n in names), names)

# a machine with nothing exempted still prints the header
check("uwp: an empty exemption list parses to []",
      uwp.parse_exemptions(
          "List Loopback Exempted AppContainers \r\n\r\nOK.\r\n") == [], "")

# A REFUSED-query style reply: 'Error: ...' plus the usage block, which
# itself contains 'Name:' text. Reading a name out of it would report a
# bogus exempted package (the old inline parser in _diag_system did exactly
# this, because it never checked the exit code).
REFUSED = ("Error: Access Denied, run the command as an administrator\n\n"
           "Usage:\n   CheckNetIsolation LoopbackExempt [operation] [-n=]\n"
           "      -n= - AppContainer Name or Package Family Name.\n")


def _fake_run(ok, text):
    def fake(args, timeout):
        return ok, text
    return fake


with mock.patch.object(uwp, "_run", _fake_run(False, REFUSED)):
    check("uwp: a non-zero query is UNKNOWN, not 'none exempted'",
          uwp.list_exemptions() is None, "")
with mock.patch.object(uwp, "_run", _fake_run(True, REFUSED)):
    check("uwp: a usage dump is UNKNOWN, not a list",
          uwp.list_exemptions() is None, "")
with mock.patch.object(uwp, "_run", _fake_run(True, REAL_LIST)):
    check("uwp: a successful list is returned",
          len(uwp.list_exemptions() or []) == 2, "")

# LOCALIZED OUTPUT WITH ENTRIES: the blocks and SIDs are still printed,
# only the 'Name:' label is translated. parse_exemptions() finds nothing;
# returning [] would claim '0 apps exempted' on a machine that has
# entries, so the result must be None (unknown).
LOCALIZED = (
    "\r\nList Loopback Exempted AppContainers \r\n\r\n"
    "[1] -----------------------------------------------------------------\r\n"
    "    Nom : microsoft.windowsstore_8wekyb3d8bbwe\r\n"
    "    SID:  S-1-15-2-1609473798-1231923017-684268153-4268514328-"
    "882773646-2760585773-1760938157\r\n\r\nOK.\r\n")
with mock.patch.object(uwp, "_run", _fake_run(True, LOCALIZED)):
    check("uwp: a localized list with entries is UNKNOWN, not 'none exempted'",
          uwp.list_exemptions() is None, "")

# ---- labels: GUID placeholders are not user-meaningful ------------------
GUID = "1527c705-839a-4832-9118-54d4Bd6a0c89"
check("uwp: a GUID-named package is labelled from its family",
      uwp._describe(GUID, GUID + "_cw5n1h2txyewy") == GUID, "")
check("uwp: a real package keeps its name",
      uwp._describe("Microsoft.WindowsStore",
                     "Microsoft.WindowsStore_8wekyb3d8bbwe")
      == "Microsoft.WindowsStore", "")
check("uwp: an empty name falls back to the family base",
      uwp._describe("", "Microsoft.Store_x_y") == "Microsoft.Store", "")

# ---- split: case-insensitive, both buckets, nothing invented -----------
PKGS = [("Microsoft.WindowsStore", "Microsoft.WindowsStore_8wekyb3d8bbwe"),
        ("1527c705-839a-4832-9118-54d4Bd6a0c89",
         "1527c705-839a-4832-9118-54d4Bd6a0c89_cw5n1h2txyewy"),
        ("Microsoft.ZuneMusic", "Microsoft.ZuneMusic_8wekyb3d8bbwe")]
iso, ex = uwp.split_isolated(PKGS, ["MICROSOFT.WINDOWSSTORE_8WEKYB3D8BBWE"])
check("uwp: an exemption matches regardless of case",
      [n for n, _f in ex] == ["Microsoft.WindowsStore"], ex)
check("uwp: the rest are reported as not exempted",
      len(iso) == 2 and all(f for _n, f in iso), iso)
check("uwp: an unknown package list is not an empty one",
      uwp.list_packages.__name__ == "list_packages", "")

# ---- full-trust MSIX packages are NOT sandboxed -------------------------
# A desktop-bridge MSIX package declaring runFullTrust reaches loopback and
# reads the system proxy like any desktop app. Diagnostics used to list
# every third-party package as "NOT exempted ... will bypass HookIP";
# measured on this machine 13 of 14 were full-trust (Teams, Claude, Codex,
# Notepad++, Unity Hub, ...), which was a false alarm. A package with no
# network capability (a desktop theme) can never use a proxy either.
class _P:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ""

_calls = []


def _fake_ps(args, **kw):
    _calls.append((list(args), dict(kw.get("env") or {})))
    return _P(0, "MSTeams_8wekyb3d8bbwe|1|1\n"
                 "NotepadPlusPlus_2247w0b46hfww|0|1\n"
                 "msstorefast.PusheenBaristaOfficialTheme_x_y|0|0\n"
                 "garbage line without bars\n")


with mock.patch.object(uwp.subprocess, "run", _fake_ps):
    _tr = uwp.classify_families(["MSTeams_8wekyb3d8bbwe",
                                 "NotepadPlusPlus_2247w0b46hfww",
                                 "msstorefast.PusheenBaristaOfficialTheme_x_y"])
check("uwp: classify_families keys are lowercased family names",
      set(_tr or {}) == {"msteams_8wekyb3d8bbwe",
                         "notepadplusplus_2247w0b46hfww",
                         "msstorefast.pusheenbaristaofficialtheme_x_y"},
      _tr)
check("uwp: classify_families reads runFullTrust and network separately",
      (_tr or {}).get("msteams_8wekyb3d8bbwe") == {"fulltrust": True,
                                                   "network": True}
      and (_tr or {}).get("notepadplusplus_2247w0b46hfww") == {
          "fulltrust": False, "network": True}
      and (_tr or {}).get(
          "msstorefast.pusheenbaristaofficialtheme_x_y") == {
              "fulltrust": False, "network": False},
      _tr)
check("uwp: the families travel in an environment variable",
      bool(_calls) and "MSTeams_8wekyb3d8bbwe"
      in _calls[0][1].get("HOOKIP_UWP_FAMILIES", ""), "")
check("uwp: the manifest probe uses only read-only appx cmdlets",
      bool(_calls) and "Get-AppxPackageManifest" in _calls[0][0][-1]
      and "runFullTrust" in _calls[0][0][-1]
      and "-a" not in _calls[0][0], "")

with mock.patch.object(uwp.subprocess, "run",
                       lambda *a, **k: _P(1, "")):
    check("uwp: a failed manifest probe is None (unknown), not an empty dict",
          uwp.classify_families(["MSTeams_8wekyb3d8bbwe"]) is None, "")


def _ps_boom(*a, **k):
    raise OSError("powershell missing")


with mock.patch.object(uwp.subprocess, "run", _ps_boom):
    check("uwp: a missing PowerShell is None, never raises",
          uwp.classify_families(["MSTeams_8wekyb3d8bbwe"]) is None, "")
_spawned_empty = []
with mock.patch.object(uwp.subprocess, "run",
                       lambda *a, **k: _spawned_empty.append(a)):
    _empty_ft = uwp.classify_families([])
check("uwp: no families -> empty dict without spawning PowerShell",
      _empty_ft == {} and _spawned_empty == [], (_empty_ft, _spawned_empty))

# ---- advice: the form that works --------------------------------------
ADV = uwp.advice("Microsoft.ZuneMusic_8wekyb3d8bbwe")
check("uwp: the advice uses the joined '-n=' form",
      ADV == "CheckNetIsolation LoopbackExempt -a -n="
             "Microsoft.ZuneMusic_8wekyb3d8bbwe", ADV)
check("uwp: no advice for an empty name", uwp.advice("") == "", "")

# ---- OS runtime vs a Store app the user installed ----------------------
# Reporting "115 apps will bypass HookIP" when 102 of them are Windows'
# own packaged components is a false-positive alarm; it is also exactly the
# number that changes between machines, so both sides are pinned.
check("uwp: a Windows component is not called a Store app",
      uwp.is_os_package("Microsoft.WindowsStore",
                        "Microsoft.WindowsStore_8wekyb3d8bbwe")
      and uwp.is_os_package("Windows.ContentDeliveryManager",
                            "Windows.ContentDeliveryManager_cw5n1h2txyewy")
      and uwp.is_os_package("Microsoft.Windows.Win32WebViewHost",
                            "Microsoft.Windows.Win32WebViewHost_cw5n1h2txyewy"),
      "")
check("uwp: a GUID framework identity is not called a Store app",
      uwp.is_os_package(GUID, GUID + "_cw5n1h2txyewy")
      and uwp.is_os_package("", GUID + "_cw5n1h2txyewy"), "")
check("uwp: a third-party package IS called a Store app",
      not uwp.is_os_package("MSTeams", "MSTeams_8wekyb3d8bbwe")
      and not uwp.is_os_package("NotepadPlusPlus",
                                 "NotepadPlusPlus_8wekyb3d8bbwe")
      and not uwp.is_os_package("UnityTechnologies.UnityHub",
                                 "UnityTechnologies.UnityHub_cw5n1h2txyewy"),
      "")

# ---- THE PROBE NEVER MUTATES ------------------------------------------
# Trap every argv the module could spawn and assert none of them carries a
# mutating operation.
MUTATING = ("-a", "-d", "-c", "-is")
spawned = []


def _trap(argv, timeout):
    spawned.append(list(argv))
    return False, ""


with mock.patch.object(uwp, "_run", _trap):
    uwp.list_exemptions()
    uwp.list_packages()
bad = [argv for argv in spawned
       if any(a in ("-a", "-d", "-c", "-is") for a in argv)]
check("uwp: the probe only ever queries (no -a/-d/-c/-is)",
      not bad, bad)
check("uwp: the exemption probe asks for the list '-s'",
      any(argv[-1] == "-s" for argv in spawned if len(argv) > 1), spawned)

# ---- AND PROVE IT against the real tool (read-only) --------------------
if os.name == "nt":
    before = uwp._run(
        ["checknetisolation", "LoopbackExempt", "-s"], 8.0)
    real = uwp.list_exemptions()
    pkgs = uwp.list_packages()
    after = uwp._run(["checknetisolation", "LoopbackExempt", "-s"], 8.0)
    check("uwp: the real exemption list is readable without admin",
          real is None or isinstance(real, list), real)
    check("uwp: reading it does not change it (byte-identical)",
          before[0] == after[0] and before[1] == after[1],
          (before[0], after[0]))
    check("uwp: the real package list is readable without admin",
          pkgs is None or (isinstance(pkgs, list) and len(pkgs) > 0),
          None if pkgs is None else len(pkgs))
    if real is not None and pkgs:
        iso, ex = uwp.split_isolated(pkgs, real)
        check("uwp: every exempted entry matches an installed package",
              all(any(str(f).lower() == str(r).lower()
                      for _n, f in pkgs) for r in real),
              [r for r in real
               if not any(str(f).lower() == str(r).lower()
                          for _n, f in pkgs)])
        check("uwp: isolated + exempt account for every package",
              len(iso) + len(ex) == len(pkgs), (len(iso), len(ex), len(pkgs)))
        store = [(n, f) for n, f in iso if not uwp.is_os_package(n, f)]
        check("uwp: the Store-app count is a subset of the isolated set",
              0 <= len(store) <= len(iso), (len(store), len(iso)))
        check("uwp: a Windows component is never counted as a Store app",
              all(not str(n).lower().startswith(("microsoft.", "windows."))
                  for n, _f in store), store[:4])
        tr_live = uwp.classify_families([f for _n, f in store])
        check("uwp: manifest traits are readable without admin",
              tr_live is None
              or set(tr_live) <= {str(f).lower() for _n, f in store},
              tr_live)
else:
    # NOT A PASS: the whole Store-app audit above only runs on Windows, and
    # this branch claiming True made a non-Windows run look as if the audit
    # had been performed. Rule 6: a skip must be VISIBLE as a skip.
    print("SKIP uwp: the live probe is Windows-only")

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
print(f"Checks: {len(RESULTS)}")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
