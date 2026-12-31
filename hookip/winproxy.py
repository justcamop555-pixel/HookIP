"""Windows system-proxy management with crash-safe restore.

- Original settings are backed up before any change (JSON in %LOCALAPPDATA%).
- A detached watchdog process restores them if HookIP is killed or crashes.
- A RunOnce entry restores them at next sign-in after power loss.
- Clean Stop/exit restores immediately.
"""
import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import socket
import subprocess
import sys
from typing import Any
import threading
import time
import winreg

from . import directlist
from . import dnsmsg


# One properly-configured kernel32 for ALL handle work in the app.
# ctypes.windll's GetLastError() is clobbered by ctypes internals, so we
# must use use_last_error=True + ctypes.get_last_error(), and give handles
# their true 64-bit type instead of truncating to c_int.
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
try:
    # Win10 1607+: the thread description is the string WinDbg / Process
    # Explorer show instead of '<unknown thread start>' — every long-lived
    # HookIP worker names itself (see set_thread_description)
    _k32.SetThreadDescription.argtypes = [wt.HANDLE, wt.LPCWSTR]
    _k32.SetThreadDescription.restype = ctypes.c_long
    _k32.GetThreadDescription.argtypes = [wt.HANDLE,
                                          ctypes.POINTER(wt.LPCWSTR)]
    _k32.GetThreadDescription.restype = ctypes.c_long
except (AttributeError, OSError):
    pass # pre-1607 Windows — the helper no-ops
_k32.CreateMutexW.restype = wt.HANDLE
_k32.CreateMutexW.argtypes = [wt.HANDLE, wt.BOOL, wt.LPCWSTR]
_k32.ReleaseMutex.argtypes = [wt.HANDLE]
_k32.ReleaseMutex.restype = wt.BOOL
_k32.CreateEventW.restype = wt.HANDLE
_k32.CreateEventW.argtypes = [wt.HANDLE, wt.BOOL, wt.BOOL, wt.LPCWSTR]
_k32.OpenEventW.restype = wt.HANDLE
_k32.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
_k32.OpenProcess.restype = wt.HANDLE
_k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_k32.SetEvent.argtypes = [wt.HANDLE]
_k32.SetEvent.restype = wt.BOOL
_k32.ResetEvent.argtypes = [wt.HANDLE]
_k32.ResetEvent.restype = wt.BOOL
_k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
_k32.WaitForSingleObject.restype = wt.DWORD
_k32.WaitForMultipleObjects.argtypes = [wt.DWORD, ctypes.POINTER(wt.HANDLE), wt.BOOL, wt.DWORD]
_k32.WaitForMultipleObjects.restype = wt.DWORD
_k32.CloseHandle.argtypes = [wt.HANDLE]
_k32.CloseHandle.restype = wt.BOOL
_k32.K32EnumProcesses.argtypes = [ctypes.POINTER(wt.DWORD), wt.DWORD,
                                  ctypes.POINTER(wt.DWORD)]
_k32.K32EnumProcesses.restype = wt.BOOL
_k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD,
                                            wt.LPWSTR,
                                            ctypes.POINTER(wt.DWORD)]
_k32.QueryFullProcessImageNameW.restype = wt.BOOL
_k32.GetProcessTimes.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                 ctypes.c_void_p, ctypes.c_void_p,
                                 ctypes.c_void_p]
_k32.GetProcessTimes.restype = wt.BOOL

HWND_BROADCAST = 0xFFFF
WM_SETTINGCHANGE = 0x001A
SYNCHRONIZE = 0x00100000


def _app_dir():
    # ONE source of truth: config.APP_DIR — the old duplicate recomputed
    # LOCALAPPDATA here, which would have diverged under portable mode
    # (HookIP.portable marker next to the exe) and split the backup,
    # restore.cmd and settings across two folders
    from .config import APP_DIR
    return APP_DIR


KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
RUNONCE_PATH = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
RUNONCE_NAME = "HookIP_Restore"
WATCHDOG_FLAG = "--hookip-watchdog"
BACKUP_PATH = os.path.join(_app_dir(), "proxy_backup.json")
RESTORE_CMD = os.path.join(_app_dir(), "restore.cmd")
# THE PAIRING IS A SNAPSHOT CONTRACT, NOT TWO INDEPENDENT NAMES. Start
# snapshots the user's proxy to BACKUP_PATH and recovery scripts point at
# RESTORE_CMD; Stop/restore (and the watchdog) must then read the SAME
# two files. Comparing them at RUNTIME means a half-done test patch (a
# start that raised before the restore in its finally block) can no
# longer leave a Stop restoring nothing while the real backup sits on
# disk, or back up to one file and look for the script at another.
_snapshot_pair = (BACKUP_PATH, RESTORE_CMD)


def _pair_place(name):
    stand = os.path.join(_app_dir(), name)
    # the pair is intact -> the authoritative app-dir file (a test that
    # redirects BOTH is explicitly asking for another location)
    if (BACKUP_PATH, RESTORE_CMD) == _snapshot_pair:
        return stand
    if name == os.path.basename(BACKUP_PATH):
        return BACKUP_PATH
    return RESTORE_CMD


def backup_path():
    """The backup file THIS process writes and reads."""
    return _pair_place(os.path.basename(BACKUP_PATH))


def restore_cmd_path():
    """The recovery script belonging to that backup."""
    return _pair_place(os.path.basename(RESTORE_CMD))

# Start-with-Windows (user preference, Settings → Startup): a plain HKCU
# Run entry — per-user, NO admin rights, fully removable by unchecking.
AUTOSTART_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME = "HookIP"


def autostart_command():
    """What Windows should run at sign-in: the frozen exe, or pythonw +
    run_hookip.py in a dev checkout (pythonw = no console window)."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "run_hookip.py")
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.isfile(pyw):
        pyw = sys.executable
    return f'"{pyw}" "{script}"'


def get_autostart():
    """Is the HKCU Run-key autostart entry present and non-empty?
    Never raises (unreadable registry = not configured)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY,
                            0, winreg.KEY_READ) as k:
            val, _typ = winreg.QueryValueEx(k, AUTOSTART_NAME)
        return bool(str(val or "").strip())
    except OSError:
        return False


def get_autostart_command():
    """Return the current Run-key value string (or '' if absent).
    Never raises."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY,
                            0, winreg.KEY_READ) as k:
            val, _typ = winreg.QueryValueEx(k, AUTOSTART_NAME)
        return str(val or "")
    except OSError:
        return ""


def autostart_exe(value):
    """The program a Run-key value launches ('' when there is none).

    Handles the quoted form Windows writes, the unquoted relative form
    some installers use ('HookIP.exe /autostart'), and a bare exe path."""
    s = str(value or "").strip()
    if not s:
        return ""
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s[1:]
    # NO QUOTES: the exe is every leading token that cannot itself be an
    # argument. 'C:\\Program Files\\HookIP\\HookIP.exe /min' must not stop
    # at the space inside 'Program Files'.
    parts = s.split(" ")
    prog = parts[0]
    for i in range(1, len(parts)):
        nxt = parts[i]
        if not nxt or nxt.startswith(("/", "-")):
            break
        prog += " " + nxt
    return prog


def autostart_points_elsewhere(value=None):
    """True when the Run entry starts a DIFFERENT copy of HookIP.

    THE "WRONG VERSION AFTER A RESTART" REPORT: the Run entry is written
    ONCE, from whatever copy was running when the box was ticked, and only
    re-checked when the user launches that same copy by hand. A user who
    updates (the new build can land in another folder - Downloads, or
    HookIP.exe.old in place when the waiter rolled back) then signs out
    and back in: the logon starts the OLD exe, which reports the old
    version, repairs nothing, and looks like "the update did not take".

    A source run, or an entry whose program is missing, is never
    reported: there is nothing honest to compare."""
    if not getattr(sys, "frozen", False):
        return False
    try:
        cur = get_autostart_command() if value is None else value
    except Exception:      # noqa: BLE001 - a check must never raise
        return False
    prog = autostart_exe(cur)
    if not prog:
        return False
    if not os.path.isfile(prog):
        return False        # stale/missing program: repair, do not report
    return os.path.normcase(os.path.abspath(prog)) != \
        os.path.normcase(os.path.abspath(sys.executable))


def dupe_run_entries():
    """Other Run/RunOnce values that start a HookIP.exe copy.

    A renamed or old build adds its own entry under its own name, so the
    SAME app starts twice at logon - two instances, two versions, one of
    them rejecting the second with 'already running'."""
    if os.name != "nt":
        return []
    out = []
    for key_path in (AUTOSTART_RUN_KEY, RUNONCE_PATH):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path,
                                0, winreg.KEY_READ) as k:
                i = 0
                while True:
                    try:
                        name, val, _typ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    i += 1
                    if str(name) == AUTOSTART_NAME:
                        continue
                    low = str(val or "").replace('"', "").lower()
                    # a HookIP exe (any folder, any rename) - not a URL or
                    # a launcher argument that merely mentions the name
                    if "\\hookip" in low and ".exe" in low:
                        out.append(f"{key_path.rsplit(chr(92), 1)[-1]}"
                                   f"\\{name}")
        except OSError:
            continue
    return sorted(set(out))


def set_autostart(enable):
    """Create/remove the per-user autostart entry. Returns (ok, detail):
    detail is '' on success or the OSError text (e.g. registry write
    denied). Removing a missing entry counts as success."""
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY,
                                0, winreg.KEY_SET_VALUE) as k:
            if enable:
                winreg.SetValueEx(k, AUTOSTART_NAME, 0, winreg.REG_SZ,
                                  autostart_command())
            else:
                try:
                    winreg.DeleteValue(k, AUTOSTART_NAME)
                except FileNotFoundError:
                    pass        # already gone — the goal state is reached
        return True, ""
    except OSError as exc:
        return False, str(exc)


def launch_problems(value):
    """Problems with how Windows would start HookIP at sign-in.

    Windows starts Run-key programs with the CURRENT DIRECTORY set to the
    USER PROFILE, not the program's folder. A copy whose data lives beside
    the exe (portable mode: HookIP.portable next to it) therefore loads a
    DIFFERENT data set at logon than it does when double-clicked - the
    'different state after a restart' report. The entry also needs no
    arguments the app does not understand (an old installer may have
    added one)."""
    out = []
    prog = autostart_exe(value)
    if prog and os.path.isfile(prog):
        folder = os.path.dirname(prog)
        if os.path.isfile(os.path.join(folder, "HookIP.portable")):
            out.append("portable copy: Windows starts it from your user "
                       "folder, so it loads different data than a "
                       "double-click - untick Start with Windows and open "
                       "the app yourself, or use the installed copy")
    return out


# ----------------------------------------------------------------------
# Command-line-tool routing (Settings → "Route CLI tools too", default OFF).
#
# Some apps never read the Windows system proxy at all: git, curl, pip, npm
# and friends follow the HTTP_PROXY / HTTPS_PROXY *environment variables*
# instead. On restricted networks where direct traffic is refused, those
# tools 'refuse to connect' no matter what HookIP does — unless the env
# vars point at HookIP. Setting them in HKCU\Environment is user space
# (NO admin), and a WM_SETTINGCHANGE("Environment") broadcast tells
# Explorer and friends to hand the new values to newly started processes.
#
# Safety design:
# - NOTHING is clobbered: if any of the three variables is already set
#   with a value that is not provably HookIP's, the whole feature is
#   skipped (a user's own proxy config must not be hijacked).
# - What HookIP wrote is recorded in env.json next to the proxy backup,
#   so Stop / crash-restore / next launch removes EXACTLY those values —
#   by value match, never by name alone (a foreign HTTP_PROXY must
#   survive every cleanup path, including a crash of HookIP itself).
# - The values only affect processes STARTED AFTER the broadcast (or
#   after Explorer restarts); already-running shells keep their old env.

ENV_KEY = r"Environment"
ENV_PATH = os.path.join(_app_dir(), "env.json")
ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")
# Base DIRECT forms at the FRONT of NO_PROXY: loopback AND private/link-
# local ranges, matching what HookIP's own PAC and Windows
# LOCAL_PROXY_OVERRIDE already bypass (isPlainHostName / 10.* / 127.* /
# 192.168.* / 172.16-31.* / 169.254.*). Without the private CIDRs a CLI
# tool on a restricted network sent a LAN/private request through the
# upstream while the browser went direct. These are the forms real
# parsers agree on: bare names/IPs (curl, CPython, Go, .NET, Node's
# fetch), CIDR (curl, Go, requests, Node fetch), and a leading-dot
# subdomain form (.localhost) for parsers where a bare name is exact-only
# (.NET HttpClient and Node's built-in http client). Asterisk forms
# ('*.localhost') were a portability bug: curl's lib/noproxy.c and .NET
# do not expand '*' in a NO_PROXY entry, so they treated '*.localhost' as
# a literal that matched nothing.
_DOT_FORMS = ("localhost", ".localhost", "127.0.0.1", "127.0.0.0/8",
              "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
              "169.254.0.0/16")
# public suffixes that are also legitimate host SUFFIXES in a NO_PROXY
# list (a bare list, or a VPN app's template). An entry that IS one of
# these switches CLI routing off for every site under it.
_PUBLIC_TLDS = frozenset({
    "com", "net", "org", "io", "co", "edu", "gov", "info", "biz", "dev",
    "app", "xyz", "online", "site", "tech", "cloud", "ru", "cn", "uk",
    "de", "jp", "in", "br", "fr", "eu", "us", "au", "ca", "nl", "it",
    "es", "pl", "se", "no", "fi", "ch", "at", "be", "cz", "ua", "tr",
})


def system_bypass_suffixes(override):
    """NO_PROXY suffixes for the NETWORK's own bypass list.

    THE BUG THIS FIXES: CLI tools never read the Windows proxy, so HookIP
    writes HTTP_PROXY/HTTPS_PROXY for them - but its NO_PROXY only carried
    the USER exclusions. Every host the NETWORK's ProxyOverride sends
    direct (a corporate intranet name, a private package registry, a
    single-label host) was therefore TUNNELED for git/curl/npm/pip while
    the browser went direct: slow, sometimes unresolvable (the intranet
    name may not exist in public DNS), and needless traffic through
    HookIP. The system proxy was effectively ignored for CLI routing.

    Only forms NO_PROXY parsers actually agree on are transferable:
    DNS suffixes ("*.corp.com" -> "corp.com") and IPv4 range wildcards
    whose trailing octets are all stars ("192.168.*" -> "192.168.0.0/16").
    Any other shExpMatch form is dropped rather than mistranslated into a
    WRONG bare name.

    "<local>" HAS NO PORTABLE NO_PROXY FORM and is deliberately dropped:
    a dot-only entry "." is treated as a literal by curl, .NET, Go,
    Node and CPython (local curl 8.23 and CPython 3.15 both confirmed it
    matches nothing), so emitting it only created a false impression of a
    single-label bypass. ProxyOverride still carries <local> for WinINET
    apps; CLI tools route those names through HookIP instead.

    PLAIN NAMES ARE WRITTEN AS SUFFIXES TOO: Windows ProxyOverride matches
    'corp.local' for an entry 'corp', and NO_PROXY parsers treat a bare
    name as a suffix, so 'corp' / 'corp.example' follow the same verdict on
    both sides. (A CLI tool using a parser that treats NO_PROXY literally
    may still differ; see the FAQ.)"""
    out = []
    for part in str(override or "").split(";"):
        s = part.strip().lower()
        if not s:
            continue
        if s == "<local>":
            continue
        if s.startswith("*."):
            s = s[2:]
        s = s.strip(".")
        if s.startswith("[") and "]" in s:
            s = s[1:].split("]")[0]
        _cidr = _ipv4_wildcard_cidr(s)
        if _cidr is not None:
            if _cidr not in out:
                out.append(_cidr)
            continue
        if (not s or "*" in s or "?" in s or "," in s or "/" in s
                or any(ord(c) < 0x21 or c == 0x7f for c in s)
                or any(c in s for c in "\"'\\;")):
            continue
        if any(ord(c) > 127 for c in s):
            # label-wise (dnsmsg): the wire form of what WinINET matches.
            # The whole-name codec REFUSES a valid 63-byte label and
            # raises, and the old handler then DROPPED the entry - a
            # bypass the user configured silently stopped existing.
            s = dnsmsg.idna_name(s)
            if not s:
                continue
        if s not in out:
            out.append(s)
    return out


def original_bypass():
    """The PRE-HookIP ProxyOverride (the network's own bypass list).

    Read from the proxy backup: by the time CLI routing is armed, apply_*
    has already replaced the live registry value with HookIP's own list,
    so the live value would be useless. Never raises -> "" when there is
    no readable backup (a fresh machine, or the first Start before any
    apply)."""
    try:
        with open(backup_path(), encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return ""
    vals = _parse_backup_text(raw)
    if not isinstance(vals, dict):
        return ""
    return str(vals.get("ProxyOverride") or "")


def env_system_bypass():
    """Suffixes the system proxy bypasses, for the CLI-tool NO_PROXY."""
    try:
        return system_bypass_suffixes(original_bypass())
    except Exception:      # noqa: BLE001 - a CLI nicety must never raise
        return []


def _ipv4_wildcard_cidr(s):
    """Translate a trailing-star IPv4 wildcard into a CIDR NO_PROXY entry.

    WinINET ProxyOverride writes private ranges as '192.168.*' / '10.*' /
    '172.16.*'; NO_PROXY has no '*' wildcard (except a full-string '*') in
    curl, .NET, Go, Node or CPython. CIDR is understood by curl's
    lib/noproxy.c, Go, Node's fetch and requests for IP-literal URLs;
    CPython's urllib proxy_bypass_environment treats CIDR tokens literally
    (verified on CPython 3.15.2), so Python CLI tools may still tunnel an
    IP-literal request unless its exact address is listed. Emitting the
    CIDR is still the portable best effort instead of silently dropping the
    range. Only forms whose literal
    octets come first and whose remaining octets are ALL '*' convert
    (e.g. '192.168.*' -> 192.168.0.0/16); a mixed form like '10.*.1.*'
    returns None and is dropped rather than widened. Returns None when
    the string is not such a wildcard."""
    if "*" not in s:
        return None
    parts = s.split(".")
    if len(parts) < 2 or len(parts) > 4 or parts[-1] != "*":
        return None
    lit = []
    for p in parts:
        if p == "*":
            break
        if not p.isdigit() or (len(p) > 1 and p.startswith("0")):
            return None
        n = int(p)
        if n < 0 or n > 255:
            return None
        lit.append(str(n))
    if not lit or len(lit) >= 4:
        return None
    # every remaining part after the first '*' must be '*'
    if any(p != "*" for p in parts[len(lit):]):
        return None
    base = ".".join(lit + ["0"] * (4 - len(lit)))
    return f"{base}/{8 * len(lit)}"


def _ipv4_cidr_entry(s):
    """Validate and normalize a scheme-less IPv4 CIDR NO_PROXY entry.

    system_bypass_suffixes() converts ProxyOverride ranges like '172.20.*'
    into '172.20.0.0/16'; _env_no_proxy_entries() treats '/' as a pasted
    URL path separator, which used to cut that CIDR back to the bare
    '172.20.0.0' (a wrong, narrow-only entry that matched no address).
    Returns the canonical 'a.b.c.d/bits' form or None.
    """
    if not isinstance(s, str) or "/" not in s:
        return None
    base, _, bits = s.partition("/")
    if not bits.isdigit() or len(bits) > 2:
        return None
    parts = base.split(".")
    if len(parts) != 4:
        return None
    octets = []
    for p in parts:
        if not p.isdigit() or len(p) > 3:
            return None
        n = int(p)
        if n > 255:
            return None
        octets.append(str(n))
    prefix = int(bits)
    if prefix > 32:
        return None
    return ".".join(octets) + "/" + str(prefix)


def _env_no_proxy_entries(excluded, extra=(), restricted=False):
    """Exclusion patterns fit for a NO_PROXY suffix list (comma-separated):
    normalized the same way the exclusions feature normalizes them
    (scheme/userinfo/port/padding cut, '*.x' collapsed to 'x'), with
    NO_PROXY-incompatible forms dropped — NO_PROXY cannot express shExpMatch
    wildcards ('staging?.x.com' would be a LITERAL dot), and a comma,
    quote or control char inside the list would corrupt every entry after
    it for tools that parse it strictly. Returns the clean suffix list.

    restricted=True: the network requires its own upstream proxy, so
    DIRECT internet is blocked — user exclusions, the network's own bypass
    list and the built-in direct INTERNET hosts (DeepAI) are not written
    into NO_PROXY here (the tunnel/system bypass/PAC suppress them for the
    same reason). The loopback/private/link-local base forms in the
    composed _DOT_FORMS head stay direct because the PAC and
    LOCAL_PROXY_OVERRIDE keep them direct too."""
    out = []
    # Built-in DeepAI Code hosts must be DIRECT for CLI/Node clients too:
    # the desktop app carries an EnvHttpProxyAgent and honors
    # HTTP_PROXY/HTTPS_PROXY, so when env routing is on the API calls
    # would otherwise re-enter the tunnel that interrupts them. The same
    # hosts are in the PAC and ProxyOverride (directlist).
    #
    # `extra` carries the NETWORK's own bypass list (the pre-HookIP
    # ProxyOverride): those hosts are direct for the browser, so CLI
    # tools must treat them the same way. Without this they were
    # tunneled - the system proxy was ignored for CLI routing.
    #
    # Orders no longer depend on a false parser claim: modern curl's
    # lib/noproxy.c scans forward and does not treat a trailing dot as a
    # catch-all. Each named domain is emitted in BOTH portable forms
    # (bare + leading-dot) so tools that differ on apex/subdomain matching
    # still agree with HookIP's own exclusion semantics.
    # restricted=True: DIRECT internet is blocked, so user exclusions, the
    # network's own bypass list and the built-in direct INTERNET hosts are
    # suppressed (the Windows ProxyOverride and served PAC apply the same
    # rule). Loopback/private/link-local base forms in _DOT_FORMS stay
    # direct because the PAC and LOCAL_PROXY_OVERRIDE keep them direct too.
    if restricted:
        _patterns: list[Any] = []
    else:
        _patterns = (list(excluded or []) + list(extra or ())
                     + list(directlist.patterns()))
    for pat in _patterns:
        raw = str(pat or "").strip().lower()
        if raw == ".":
            # A dot-only NO_PROXY entry matches nothing in curl, .NET, Go,
            # Node or CPython - emitting it was a dead promise. WinINET
            # <local> stays on ProxyOverride only.
            continue
        s = raw.rstrip(".")
        had_scheme = bool(re.match(r"^[a-z0-9+.-]+://", s))
        if had_scheme:
            s = re.sub(r"^[a-z0-9+.-]+://", "", s)
        else:
            # A scheme-less IPv4 CIDR (from system_bypass_suffixes) must
            # survive the path split below; '/' is a path separator only
            # for pasted URLs / host/path junk.
            _cidr_entry = _ipv4_cidr_entry(s)
            if _cidr_entry is not None:
                if _cidr_entry not in out and _cidr_entry not in _DOT_FORMS:
                    out.append(_cidr_entry)
                continue
        # cut path/userinfo — but only cut the QUERY part on a real URL:
        # in a scheme-less pattern '?' is a shExpMatch wildcard the
        # exclusions feature deliberately keeps (same rule as the
        # tunnel-side normalizer), and NO_PROXY cannot express it —
        # reject those below instead of truncating them into a WRONG
        # bare name ('staging?.x.com' cut at '?' became 'staging',
        # which as a NO_PROXY suffix matches hosts it was never meant
        # to match)
        s = (s.split("/")[0].split("?")[0] if had_scheme
             else s.split("/")[0]).split("@")[-1]
        # (scheme-less IPv4 CIDRs were handled above; other scheme-less
        # values still drop any pasted path suffix here)
        if s.startswith("[") and "]" in s:
            s = s[1:].split("]")[0]
        elif s.count(":") == 1 and s.split(":", 1)[1].isdigit():
            s = s.split(":", 1)[0]
        s = s.strip(".")
        if s.startswith("*."):
            s = s[2:]          # a suffix list already covers subdomains
        # HookIP's tunnel/PAC normalize '.x' and '*.x' to 'x' (apex AND
        # subdomains), so writing 'x' here is parity, not widening. The
        # leading-dot variant is added later during composition for tools
        # whose bare entry is exact-only.
        # LOOPBACK ARRIVES AS 'localhost', '127.*' OR '[::1]': keep the
        # exact host forms in the entry list (the composed value's
        # _DOT_FORMS head also carries .localhost and 127.0.0.0/8).
        if s in ("localhost", "127.0.0.1", "::1", "[::1]"):
            for form in ("localhost", "127.0.0.1", "::1"):
                if form not in out:
                    out.append(form)
            continue
        _cidr = _ipv4_wildcard_cidr(s)
        if _cidr is not None:
            if _cidr not in out:
                out.append(_cidr)
            continue
        # PRIVATE RANGES ARE NUMERIC, NOT HOSTNAME SUFFIXES: NO_PROXY
        # 'limited' mode matches domains, so a numeric range entry can
        # never match anything - writing one would be a lie, and '10.*'
        # rewritten to '10' would match the hostname '10.example.com'.
        # IPv6 literals also start with a digit but contain ':' — they are
        # real host entries, not numeric domain labels.
        if s[:1].isdigit() and ":" not in s and ("*" in s or s.count(".") == 0):
            continue
        if (not s or "*" in s or "?" in s or "," in s
                or any(ord(c) < 0x20 or ord(c) == 0x7f for c in s)
                or any(c in s for c in "\"'\\;")):
            continue
        if any(ord(c) > 127 for c in s):
            # IDN in punycode: the tunnel/PAC/ProxyOverride sides all
            # compare the punycode wire form — a UTF-8 NO_PROXY entry
            # would never match the punycode hostname the tool sees
            # (the excluded IDN site stayed fragmented through HookIP
            # for CLI tools only). Same label-wise helper as the tunnel.
            s = dnsmsg.idna_name(s)
        if s in out or s in _DOT_FORMS:
            continue           # dedupe; base entries are already covered
        out.append(s)
    return out


_env_no_proxy_dropped = 0  # entries the 1600-char cap cut from the
                           # LAST _env_no_proxy() call (reported by
                           # set_user_env_proxy's detail — a silently
                           # truncated NO_PROXY means excluded sites
                           # stay tunneled for CLI tools, breaking the
                           # one-verdict-per-pattern promise)

def _env_no_proxy(excluded, extra=(), base=None, restricted=False):
    """The NO_PROXY value HookIP writes: loopback first, then the user's
    exclusions — CLI tools honoring NO_PROXY must send the SAME sites
    DIRECT the system proxy already sends them, or 'excluded site' means
    two different things (browsers direct, git/curl still fragmented
    through HookIP). Capped: a huge list must not produce a multi-KB env
    var some tools truncate silently; when the cap cuts in, the log's
    truncation warn for the manual bypass list covers the same cause.

    Each named domain is written in the two portable forms real parsers
    understand: bare (curl/CPython/Go match apex + subdomains) and
    leading-dot (curl/.NET/Go/Node match subdomains). That covers the
    difference between .NET's exact-only bare entries and the bare suffix
    match used by curl/CPython without relying on '*' wildcards, which
    curl/.NET/Go/CPython do not expand. IP literals, single-label names
    and CIDR ranges are written once. `base` carries a PRE-EXISTING
    NO_PROXY a user (or the Docker/WSL installer) already had: those
    entries keep going direct, they are just part of HookIP's composed
    list now, so switching CLI routing on never silently tunnels a host
    it used to keep direct."""
    _pre = []
    for _p in str(base or "").replace(" ", ",").split(","):
        _raw = _p.strip().lower()
        if _raw == ".":
            _p = "."
        else:
            _p = _raw.rstrip(".")
        if _p and _p not in _pre:
            # Preserve a literal "." (foreign <local> form) and "*" too:
            # dropping either silently changes what the user's CLI tools
            # direct while still warning about it.
            _pre.append(_p)
    head = ",".join(list(_DOT_FORMS) + [p for p in _pre if p not in _DOT_FORMS])
    total = len(head)
    entries = _env_no_proxy_entries(excluded, extra, restricted=restricted)
    _variants = []
    for s in entries:
        if s in _DOT_FORMS:
            continue
        if ("." in s and "/" not in s and ":" not in s
                and not s.startswith(".")
                and not s.replace(".", "").isdigit()):
            _variants.extend([s, "." + s])
        else:
            _variants.append(s)
    entries = _variants
    parts = []
    for s in entries:
        add = len(s) + 1
        if total + add > 1600:
            break
        parts.append(s)
        total += add
    global _env_no_proxy_dropped
    _env_no_proxy_dropped = len(entries) - len(parts)
    # a pre-existing entry is NEVER dropped because of the cap
    return head + ("," + ",".join(parts) if parts else "")


_ENV_RECORD_CACHE = {"key": None, "data": {}}


def _env_record():
    """Values HookIP last wrote ({} when missing/corrupt).

    Cached by (path, mtime_ns, size): the running guard reads this every
    dashboard tick, and an 8 ms JSON load per tick was ~1% of the UI
    thread for a value that changes once per session. A stat is ~0.05 ms;
    the file is re-read only when it actually changed (key carries the
    path so tests that patch ENV_PATH never see a stale record)."""
    try:
        st = os.stat(ENV_PATH)
        key = (ENV_PATH, st.st_mtime_ns, st.st_size)
    except OSError:
        _ENV_RECORD_CACHE["key"] = None
        _ENV_RECORD_CACHE["data"] = {}
        return {}
    if _ENV_RECORD_CACHE["key"] == key:
        return _ENV_RECORD_CACHE["data"]
    try:
        with open(ENV_PATH, encoding="utf-8") as f:
            d = json.load(f)
        data = d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        data = {}
    _ENV_RECORD_CACHE["key"] = key
    _ENV_RECORD_CACHE["data"] = data
    return data


def foreign_proxy_live(vals, port, token=""):
    """True when the live system proxy belongs to SOMEONE ELSE right now.

    HookIP's restore writes its Start-time snapshot back. That is right
    when the live settings are HookIP's (or a dead HookIP pointer), and
    WRONG when another program took the setting over after Start - a VPN
    client, a policy push, another proxy tool. Overwriting a live VPN
    configuration on Stop is what makes every site fail afterwards, and it
    violates the same "never overwrite another tool's values" rule the
    CLI-env code follows.
    """
    try:
        v = vals or {}
    except Exception:      # noqa: BLE001 - never raise into a restore
        return False
    ac = str(v.get("AutoConfigURL") or "")
    if ac:
        # EXACT URL (the same rule _is_ours / pac_url_is_ours use): the old
        # `token in ac and ac.endswith(".pac")` substring test called a
        # FORGED remote PAC `http://evil.example/<token>.pac` "ours" (the
        # token is readable in HKCU), so Stop treated a foreign PAC as
        # HookIP's own and wrote its pre-session snapshot over it. The
        # loopback shape test still recognises a stale HookIP PAC.
        ours_pac = bool(pac_url_is_ours(ac, port, token)) or looks_like_ours(v)
        if not ours_pac:
            return True
    ps = str(v.get("ProxyServer") or "")
    if ps and v.get("ProxyEnable"):
        if _is_ours(v, port, token) or looks_like_ours(v):
            return False
        # A STALE HookIP POINTER IS OURS TO FIX: an old port from a
        # previous session (or the bind-fallback range) must still be
        # restorable, or Stop would leave a dead proxy in place.
        if looks_like_hookip_pointer(ps, port):
            return False
        return True
    return False

def looks_like_hookip_pointer(value, port=None):
    """True when an HTTP_PROXY/HTTPS_PROXY value points at HookIP ITSELF.

    Used to tell a STALE HookIP entry (a previous session left
    http://127.0.0.1:8890 behind, or the port moved and the old one is now
    dead) from another tool's local proxy (Clash on 7890, Fiddler on
    8888). Calling HookIP's own leftover "set by something else" made the
    app report a third party that does not exist and refuse to repair a
    pointer it wrote itself.

    THE LINE IS THE PORT, NOT LIVENESS: HookIP only ever writes
    http://127.0.0.1:<its own port>, so a loopback pointer at ANY OTHER
    port (Fiddler 8888, Clash 7890, a corporate relay) was never ours -
    alive or dead. Treating a dead one as "ours" would let HookIP steal a
    variable the user intends to point at a tool they have not started
    yet; the earlier draft used "nothing is listening" and did exactly
    that.

    Accepted as HookIP's: the configured port, the default 8890 and the
    18890-18899 bind-fallback range.
    """
    raw = str(value or "").strip().lower()
    if not raw:
        return False
    for prefix in ("http://", "https://", "socks5://", "socks4://", "socks://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    raw = raw.split("/", 1)[0]
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    host, sep, port_s = raw.rpartition(":")
    if not sep or not port_s.isdigit():
        return False
    if host.strip("[]").lower() not in ("127.0.0.1", "localhost", "::1"):
        return False
    got = int(port_s)
    try:
        _own = int(port) if port else _HOOKIP_PORT
    except (TypeError, ValueError):
        _own = _HOOKIP_PORT
    if got in (_own, _HOOKIP_PORT) or 18890 <= got <= 18899:
        return True
    # A PORT HOOKIP HAS ACTUALLY USED (this session, or the backup's meta
    # after a port move): the range above is a guess, and with "Remember
    # settings" the port is the USER's choice - a stale pointer at that
    # port then looked like another tool's and was never repaired.
    return got in _PORTS_SEEN


_HOOKIP_PORT = 8890          # the default; the caller may pass its own
# every port HookIP has pointed a proxy at this session (see note_own_port)
_PORTS_SEEN: set[int] = {8890}


def note_own_port(port):
    """Remember a port HookIP bound or wrote into a proxy setting.

    The ownership test used to accept only the configured port, the
    default and the 18890-18899 bind-fallback range. With "Remember
    settings" the port is the USER's choice, so a stale pointer from the
    previous session at (say) 9000 looked like another tool's: it was
    never repaired and the log blamed a proxy that did not exist."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        return
    if 1 <= p <= 65535:
        _PORTS_SEEN.add(p)


def own_ports():
    """Every port HookIP has pointed a proxy at this session (ascending).

    The restore and stale-pointer paths must ask "is this loopback port
    MINE?" about all of them, not only the configured one: a bind fallback
    or a remembered custom port is still HookIP's own pointer, and treating
    it as foreign is what left Windows routing through a dead port.
    """
    return sorted(_PORTS_SEEN)


def _read_env_values():
    r"""Current HKCU\Environment values for the three variables.
    Never raises (unreadable registry = treat as unset)."""
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_KEY, 0,
                            winreg.KEY_READ) as k:
            for name in ENV_NAMES:
                try:
                    v, _typ = winreg.QueryValueEx(k, name)
                except OSError:
                    continue
                if isinstance(v, str) and v.strip():
                    out[name] = v.strip()
    except OSError:
        pass
    return out


def _is_our_env_value(name, v, port=None, recorded=None, excluded=None,
                      extra=None, restricted=False):
    """Provably written by HookIP? A value is ours only when it matches
    what env.json recorded, the exact http://127.0.0.1:<port> form for
    the given port, or the exact NO_PROXY form we write. Anything else
    (even another local proxy on a different port) is foreign."""
    v = (v or "").strip()
    rec = (recorded or {}).get(name, "").strip()
    if rec and rec == v:
        return True
    if name == "NO_PROXY":
        bare = v.lower().replace(" ", "") in ("localhost,127.0.0.1",
                                             "127.0.0.1,localhost")
        if bare:
            return True
        # the exclusions-bearing form is only provable when the caller
        # supplies the same exclusion list we wrote it from — without a
        # record and without that list the match is refused (a user could
        # have written any suffix list themselves). On a restricted
        # network the expected list has no exclusions at all, so it is
        # computable even when the caller passes excluded=None
        # (_cli_env_excluded() returns None while an upstream is set).
        if excluded is not None or restricted:
            _base_np = None
            _hk = (recorded or {}).get("_hookip")
            if isinstance(_hk, dict) and _hk.get("preserved_no_proxy"):
                _orig_np = _hk.get("original_no_proxy")
                if isinstance(_orig_np, str):
                    _base_np = _orig_np
            return v.lower().replace(" ", "") == \
                _env_no_proxy(excluded, extra, base=_base_np,
                              restricted=restricted).lower().replace(" ", "")
        return False
    if port is not None:
        return v.lower() == f"http://127.0.0.1:{int(port)}"
    return False


def _broadcast_env_change():
    """WM_SETTINGCHANGE("Environment") off-thread: Explorer caches the
    env block and needs the broadcast to pass it to newly launched apps.
    (New processes also read HKCU\\Environment at their own creation, so
    a broadcast that nothing hears is harmless.)"""
    def _send():
        try:
            ctypes.windll.user32.SendMessageTimeoutW(
                HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment",
                0x0002, 3000, None)
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()


def set_user_env_proxy(port, excluded=None, system_bypass=None,
                       restricted=False):
    """Point HTTP_PROXY/HTTPS_PROXY at HookIP for NEW command-line
    processes while HookIP runs. Adaptive per variable: a foreign proxy
    variable is preserved while the free one is still routed; a foreign
    NO_PROXY is preserved inside the composed list and restored on Stop.
    NO_PROXY carries the user's exclusions too (capped) — an excluded
    site must go direct for git/curl/pip the same way it does for the
    system proxy.
    Returns (ok, detail); detail is an honest reason when skipped."""
    global _env_no_proxy_dropped
    port = int(port)
    _extra = list(system_bypass or ())
    recorded = _env_record()
    cur = _read_env_values()
    # Remember the user's ORIGINAL foreign NO_PROXY in env.json, not just
    # the composed value we wrote. The next re-assert must compose from the
    # original again (not treat our own composed list as the foreign base),
    # and Stop must restore the original verbatim instead of deleting it.
    rec_hookip: dict = {}
    _hk_saved = recorded.get("_hookip")
    if isinstance(_hk_saved, dict):
        rec_hookip = _hk_saved
    rec_orig: str | None = None
    if rec_hookip.get("preserved_no_proxy"):
        _orig_saved = rec_hookip.get("original_no_proxy")
        if isinstance(_orig_saved, str):
            rec_orig = _orig_saved
    cur_np = str(cur.get("NO_PROXY") or "").strip()
    rec_np = str(recorded.get("NO_PROXY") or "").strip()
    if not (rec_np and cur_np == rec_np):
        rec_orig = None          # the live value changed; old original stale
    base_np = rec_orig
    foreign_no_proxy = base_np is not None

    def _np_value():
        return _env_no_proxy(excluded, _extra, base=base_np,
                             restricted=restricted)

    env = {"HTTP_PROXY": f"http://127.0.0.1:{port}",
           "HTTPS_PROXY": f"http://127.0.0.1:{port}",
           "NO_PROXY": _np_value()}

    def _foreign(n, v):
        """Not provably HookIP's? (NO_PROXY is special: its exact form is
        a string a user could have written themselves, so the bare form
        match is NEVER trusted here — only the record or an HTTP/HTTPS
        pair that is ours makes it ours.)"""
        if n == "NO_PROXY":
            rec = (recorded.get("NO_PROXY") or "").strip()
            if rec and rec == v:
                return False
            if excluded is not None:
                return not _is_our_env_value(n, v, port=port,
                                             recorded=recorded,
                                             excluded=excluded, extra=_extra,
                                             restricted=restricted)
            pair = ("HTTP_PROXY" in cur or "HTTPS_PROXY" in cur) and all(
                _is_our_env_value(p, cur.get(p, ""), port=port,
                                  recorded=recorded)
                for p in ("HTTP_PROXY", "HTTPS_PROXY"))
            return not pair
        return not _is_our_env_value(n, v, port=port, recorded=recorded)

    foreign = {n: v for n, v in cur.items() if _foreign(n, v)}
    kept = {}                     # foreign variables we deliberately leave
    if foreign:
        # ADAPTIVE, PER VARIABLE: a foreign value is preserved, but the
        # variables HookIP CAN set are still routed. All-or-nothing made
        # the feature a no-op on every machine where ANY tool had set one
        # variable - the common corporate case is a lone HTTP_PROXY, and
        # then HTTPS (what git/curl/pip actually use) went direct.
        for n in ("HTTP_PROXY", "HTTPS_PROXY"):
            if n in foreign:
                kept[n] = foreign[n]
                env.pop(n, None)
        if "NO_PROXY" in foreign:
            # A standalone foreign NO_PROXY is COMMON (corporate VPN,
            # Docker, curl profiles) and is not a proxy configuration: do
            # not throw their list away. But NEVER dropping it silently is
            # the other half of the bug: the user's LinuxContainer
            # NO_PROXY (written by the Docker/WSL installer) stayed in
            # force while git/curl now went through HookIP, so an
            # intranet registry or the corporate proxy itself became
            # unreachable for every CLI tool. The foreign entries become
            # SUFFIXES in a composed list (they keep going direct, exactly
            # as before) and the result names its source.
            foreign_no_proxy = True
            base_np = str(foreign["NO_PROXY"])
            kept["NO_PROXY"] = foreign["NO_PROXY"]
            env["NO_PROXY"] = _np_value()
            # Don't report a cap warning for a value we are NOT writing.
            _env_no_proxy_dropped = 0
        if not any(n in env for n in ("HTTP_PROXY", "HTTPS_PROXY")):
            # No proxy variable is free to route: do not overwrite the
            # user's foreign NO_PROXY with a composed value either.
            return False, ("skipped — no proxy variable was free to set "
                           "(another tool already set "
                           + ", ".join(f"{n}={v}"
                                       for n, v in sorted(kept.items()))
                           + ")")
    elif "NO_PROXY" in cur and not _is_our_env_value(
            "NO_PROXY", cur["NO_PROXY"], port=port, recorded=recorded,
            extra=_extra, restricted=restricted):
        # CONFLICT FIX: the PRESERVATION must survive the re-assert tick.
        # The first call pops NO_PROXY from env and records only
        # HTTP/HTTPS — but on the NEXT call the guard re-reads the env
        # and the record no longer proves NO_PROXY ours, so the old code
        # fell through to the write path and OVERWROTE the user's list
        # with HookIP's own (the 'migrate stale bare list' rule ate a
        # foreign list it could not prove). A NO_PROXY that is not
        # provably ours — bare form, record match, or the exact computed
        # form — is preserved here on EVERY call, while the provably-ours
        # bare legacy form still migrates to the new list.
        foreign_no_proxy = True
        env.pop("NO_PROXY", None)
        _env_no_proxy_dropped = 0
    # IDEMPOTENT FAST PATH: every value already matches what we would
    # write (re-Start after a crash-restart, or the guard's re-assert
    # tick). Skip the registry write, the record rewrite AND the
    # WM_SETTINGCHANGE broadcast — a broadcast costs ~0.7 s of system
    # message traffic for literally no change.
    # built-in direct hosts are appended to NO_PROXY: when the record was
    # lost, the value is still EXACTLY the one we would write, so the
    # re-assert is an idempotent no-op (the record is refreshed below)
    def _matches(n, v):
        if n == "NO_PROXY":
            # EXACT new form only: an older HookIP session wrote the bare
            # loopback list before built-in DeepAI hosts were added. The
            # bare form is still "ours" for cleanup, but NOT sufficient to
            # skip this re-assert — otherwise DeepAI stays tunneled for
            # CLI/Node clients forever (the setting never migrates).
            return str(v or "").strip() == _np_value()
        return _is_our_env_value(n, v, port=port, recorded=recorded,
                                 excluded=excluded, extra=_extra,
                                 restricted=restricted)

    def _record_payload() -> dict[str, object]:
        out: dict[str, object] = dict(env)
        if foreign_no_proxy and base_np is not None:
            out["_hookip"] = {"preserved_no_proxy": True,
                              "original_no_proxy": base_np}
        return out

    # a stale NO_PROXY list is NEVER a no-op: the built-in
    # DeepAI hosts must be migrated in even when the old bare list was ours
    _np_stale = ("NO_PROXY" in env and "NO_PROXY" in cur and
                 str(cur.get("NO_PROXY") or "").strip()
                 != env["NO_PROXY"])
    if not _np_stale and all(_matches(n, v)
           for n, v in env.items() if n in cur) and all(n in cur for n in env):
        _rec_now = _record_payload()
        if dict(recorded) != _rec_now:
            # the record is the cleanup anchor: refresh it silently
            try:
                with open(ENV_PATH, "w", encoding="utf-8") as f:
                    json.dump(_rec_now, f)
            except OSError:
                pass
        return True, "already set — nothing to do"
    # bound BEFORE the try: the rollback except reads it, and a linter
    # rightly flags a try-block assignment as possibly unbound there
    written = []
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, ENV_KEY,
                                0, winreg.KEY_SET_VALUE) as k:
            for name, v in env.items():
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, v)
                written.append((name, v))
    except OSError as exc:
        # PARTIAL-WRITE ROLLBACK: a failure mid-loop used to leave e.g.
        # HTTP_PROXY set with NO record (the record write never ran) —
        # and the next-launch self-heal only clears the CURRENT port's
        # form, so after a port change the stale entry survived with a
        # dead port. Delete exactly what WE just wrote (the values are
        # known — provably ours), then report the failure.
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_KEY,
                                0, winreg.KEY_SET_VALUE) as k:
                for name, v in written:
                    try:
                        cur_v, _t = winreg.QueryValueEx(k, name)
                    except OSError:
                        continue
                    if isinstance(cur_v, str) and cur_v.strip() == v:
                        winreg.DeleteValue(k, name)
        except OSError:
            pass
        return False, f"registry write failed: {exc}"
    # THE RECORD MUST CARRY WHAT WE OVERWROTE: NO_PROXY is usually
    # the user's own list (VPN/Docker/curl), and it is preserved
    # rather than written - so json.dump(env) recorded no NO_PROXY,
    # and clear_user_env_proxy deliberately LEAVES a NO_PROXY it
    # cannot prove. The user's own list is never at risk, but the
    # file can no longer say which values this session owns. Store
    # only the values we set, plus the list we deliberately left
    # alone, under the reserved _hookip key.
    _rec = _record_payload()    # str values plus the reserved marker
    try:
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            json.dump(_rec, f)
    except OSError:
        pass    # best effort: exact-match cleanup also accepts the port form
    _broadcast_env_change()
    _set = [n for n in ("HTTP_PROXY", "HTTPS_PROXY") if n in env]
    detail = (", ".join(_set) + f" → {env[_set[0]]}" if _set
              else "no proxy variable was free to set")
    _kept_proxy = sorted(n for n in kept if n != "NO_PROXY")
    if _kept_proxy:
        # NAME WHAT WAS LEFT ALONE: the user has to know that half their
        # CLI traffic may still use the other tool's proxy.
        detail += (" — kept another tool's "
                   + ", ".join(_kept_proxy)
                   + " (never overwritten)")
    if kept and _extra and not restricted:
        # say it out loud: the network's own bypass list is honoured, so
        # an intranet host does not silently go through the tunnel
        detail += (" — the network proxy's own bypass list is kept "
                   "direct for CLI tools too")
    if foreign_no_proxy:
        _np_tokens = [x.strip() for x in
                      str(cur.get("NO_PROXY") or "").lower().split(",")]
        detail += (" — existing NO_PROXY kept and extended "
                   "(original entries restored on Stop)")
        if "*" in _np_tokens:
            detail += (" — WARNING: NO_PROXY=* makes CLI tools bypass "
                       "HookIP completely; remove the * or disable CLI "
                       "routing to avoid broken downloads")
        elif any(t.lstrip(".") in _PUBLIC_TLDS for t in _np_tokens
                 if t and not t.startswith("*")):
            # A PUBLIC SUFFIX IN NO_PROXY SWITCHES CLI ROUTING OFF FOR
            # EVERY SITE UNDER IT: 'com' (a bare list or a VPN app's
            # template) sends every .com host direct - that is a silent
            # total bypass the old code accepted without a word.
            _hits = sorted(t for t in _np_tokens
                           if t.lstrip(".") in _PUBLIC_TLDS)
            detail += (" — WARNING: the existing NO_PROXY contains a top-"
                       "level domain (" + ", ".join(_hits) + "): CLI tools "
                       "then bypass HookIP for every site under it. Remove "
                       "that entry if those downloads fail")
    if _env_no_proxy_dropped:
        detail += (f" — NO_PROXY capped: {_env_no_proxy_dropped} of "
                   f"{len(_env_no_proxy_entries(excluded, restricted=restricted) or [])} "
                   "exclusions dropped (var would exceed 1600 "
                   "chars; those sites stay tunneled for CLI tools)")
    return True, detail



def clear_user_env_proxy(port=None, excluded=None, system_bypass=None,
                         restricted=False):
    """Remove the env entries HookIP wrote. A value is removed only when
    it matches env.json, the exact 127.0.0.1:<port> form, or our exact
    NO_PROXY form (including the exclusions-bearing form when the caller
    supplies the same exclusion list) — foreign values are NEVER touched.
    Returns (cleared_any, detail)."""
    recorded = _env_record()
    cur = _read_env_values()
    ours = [n for n, v in cur.items()
            if _is_our_env_value(n, v, port=port, recorded=recorded,
                                 excluded=excluded,
                                 extra=list(system_bypass or ()),
                                 restricted=restricted)]
    # Restore the user's original foreign NO_PROXY (if this session composed
    # around one) instead of deleting it. Do this BEFORE the NO_PROXY-only
    # ambiguity guard: when both HTTP(S)_PROXY were foreign the record still
    # proves the composed NO_PROXY is ours to restore. An old record without
    # the stored original leaves the composed value untouched rather than
    # losing it.
    restore_no_proxy: str | None = None
    hk: dict = {}
    _hk_saved = recorded.get("_hookip")
    if isinstance(_hk_saved, dict):
        hk = _hk_saved
    if "NO_PROXY" in ours and hk.get("preserved_no_proxy"):
        orig_np = hk.get("original_no_proxy")
        if isinstance(orig_np, str):
            restore_no_proxy = orig_np
        ours.remove("NO_PROXY")
    # NO_PROXY extra guard: with no record and no port to anchor it, the
    # exact form alone is ambiguous — the user may have set the very same
    # string themselves. NO_PROXY is only removable when HookIP's
    # HTTP_PROXY or HTTPS_PROXY is provably ours in the SAME sweep.
    if "NO_PROXY" in ours and "HTTP_PROXY" not in ours and \
            "HTTPS_PROXY" not in ours:
        ours.remove("NO_PROXY")
    # A record WITH HTTP/HTTPS but WITHOUT NO_PROXY means this session
    # deliberately preserved a foreign NO_PROXY (common VPN/Docker list).
    # Do not mistake its bare loopback form for a value we wrote.
    if (set(ours) & {"HTTP_PROXY", "HTTPS_PROXY"}) and recorded \
            and "NO_PROXY" not in recorded:
        # A record WITHOUT NO_PROXY means this session deliberately
        # preserved the user's own list (VPN/Docker/curl) - never remove it,
        # even when the caller supplied an exclusion list that happens to
        # produce the same string.
        ours = [n for n in ours if n != "NO_PROXY"]
    if ("NO_PROXY" in ours and recorded
            and "NO_PROXY" not in recorded):
        ours.remove("NO_PROXY")
    if not ours and restore_no_proxy is None:
        if recorded:
            try:
                os.remove(ENV_PATH)   # record describes nothing anymore
            except OSError:
                pass
        return False, "nothing to clear"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ENV_KEY,
                            0, winreg.KEY_SET_VALUE) as k:
            for name in ours:
                winreg.DeleteValue(k, name)
            if restore_no_proxy is not None:
                winreg.SetValueEx(k, "NO_PROXY", 0, winreg.REG_SZ,
                                  restore_no_proxy)
    except OSError as exc:
        return False, f"registry write failed: {exc}"
    try:
        os.remove(ENV_PATH)
    except OSError:
        pass    # gone later; a stale record is value-matched anyway
    _broadcast_env_change()
    cleared_names = list(ours)
    if restore_no_proxy is not None:
        cleared_names.append("NO_PROXY")
    return True, ", ".join(cleared_names)



# CLI processes that commonly cache the environment block for their whole
# lifetime: a terminal/git/pip/Node session started BEFORE routing was armed
# keeps the old (direct) environment even though Explorer was notified.
_CLI_PROCESS_NAMES = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
    "git.exe", "curl.exe", "wget.exe", "ssh.exe",
    "scp.exe", "python.exe", "pythonw.exe", "node.exe", "npm.cmd",
    "npx.cmd", "yarn.cmd", "pnpm.cmd", "pip.exe", "pip3.exe",
    "winget.exe", "choco.exe", "java.exe", "mvn.cmd", "gradle.bat",
    "go.exe", "cargo.exe", "conda.exe", "docker.exe",
})


def running_cli_processes(before=None, after=None):
    """Names of CLI-capable processes running now (best effort).

    `before`/`after` are epoch bounds on process creation time: use
    before=armed_at to tell the user which already-open shells/CLI
    sessions will NOT see a newly written HTTP_PROXY. Never raises;
    access-denied/system processes are skipped. Returns sorted names."""
    if os.name != "nt":
        return []
    try:
        cap = 8192
        pids = (wt.DWORD * cap)()
        needed = wt.DWORD()
        if not _k32.K32EnumProcesses(pids, ctypes.sizeof(pids),
                                     ctypes.byref(needed)):
            return []
        count = min(cap, int(needed.value) // ctypes.sizeof(wt.DWORD))
    except Exception:          # noqa: BLE001 - detection only
        return []
    me = os.getpid()
    found = set()
    for i in range(count):
        pid = int(pids[i])
        if not pid or pid == me:
            continue
        h = _k32.OpenProcess(0x1000, False, pid)   # QUERY_LIMITED
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(1024)
            n = wt.DWORD(len(buf))
            if not _k32.QueryFullProcessImageNameW(
                    h, 0, buf, ctypes.byref(n)):
                continue
            name = os.path.basename(buf.value).lower()
            if name not in _CLI_PROCESS_NAMES:
                continue
            if before is not None or after is not None:
                created = (wt.FILETIME(), wt.FILETIME(),
                           wt.FILETIME(), wt.FILETIME())
                if not _k32.GetProcessTimes(
                        h, ctypes.byref(created[0]), ctypes.byref(created[1]),
                        ctypes.byref(created[2]), ctypes.byref(created[3])):
                    continue
                ft = (int(created[0].dwHighDateTime) << 32) | \
                    int(created[0].dwLowDateTime)
                start = ft / 10_000_000.0 - 11644473600.0
                if before is not None and start >= before:
                    continue
                if after is not None and start <= after:
                    continue
            found.add(name)
            if len(found) >= 32:
                break
        finally:
            _k32.CloseHandle(h)
    return sorted(found)


# ----------------------------------------------------------------------
_SOCKADDR_IN6_TYPE = None


def _sockaddr_in6_type():
    """ctypes SOCKADDR_IN6 (28 bytes), defined once per process."""
    global _SOCKADDR_IN6_TYPE
    if _SOCKADDR_IN6_TYPE is None:
        class _SockaddrIn6(ctypes.Structure):
            _fields_ = [("sin6_family", wt.USHORT),
                        ("sin6_port", wt.USHORT),
                        ("sin6_flowinfo", wt.ULONG),
                        ("sin6_addr", ctypes.c_ubyte * 16),
                        ("sin6_scope_id", wt.ULONG)]
        _SOCKADDR_IN6_TYPE = _SockaddrIn6
    return _SOCKADDR_IN6_TYPE


def _best_interface_v4():
    """(rc, ifindex) from GetBestInterface for a public IPv4 address.

    None when the API itself is unavailable."""
    try:
        import socket as _socket
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        fn = iphlpapi.GetBestInterface
        fn.argtypes = [wt.DWORD, ctypes.POINTER(wt.DWORD)]
        fn.restype = wt.DWORD
        # IN_ADDR is a network-order 32-bit value; little-endian storage
        # of these bytes is what ctypes passes on x64 Windows.
        dest = int.from_bytes(_socket.inet_aton("8.8.4.4"), "little")
        ifindex = wt.DWORD(0)
        rc = int(fn(dest, ctypes.byref(ifindex)))
        return (rc, int(ifindex.value))
    except Exception:  # noqa: BLE001 — detection is best-effort
        return None


def _best_interface_v6():
    """(rc, ifindex) from GetBestInterfaceEx for a public IPv6 address.

    An IPv6-only network has NO IPv4 default route; the IPv4-only query
    used to return "if:-" (offline) and reset caches / log a false
    network-loss event while the browser worked over IPv6. None when the
    API itself is unavailable."""
    try:
        import socket as _socket
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        fn = getattr(iphlpapi, "GetBestInterfaceEx", None)
        if fn is None:
            return None
        fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.ULONG)]
        fn.restype = wt.DWORD
        sa = _sockaddr_in6_type()()
        sa.sin6_family = 23                 # AF_INET6
        sa.sin6_port = 0
        sa.sin6_flowinfo = 0
        sa.sin6_scope_id = 0
        addr = _socket.inet_pton(_socket.AF_INET6,
                                 "2001:4860:4860::8888")
        ctypes.memmove(sa.sin6_addr, addr, 16)
        ifindex = wt.ULONG(0)
        rc = int(fn(ctypes.byref(sa), ctypes.byref(ifindex)))
        return (rc, int(ifindex.value))
    except Exception:  # noqa: BLE001 — detection is best-effort
        return None


def network_identity():
    """Best-effort identity of the interface Windows would use for the
    internet. GetBestInterface (IPv4) and GetBestInterfaceEx (IPv6
    fallback) return the default-route ifindex and fail when there is NO
    route — this catches Wi-Fi<->Ethernet moves whose DNS servers are
    identical, a total disconnect that leaves stale DNS values in the
    registry, and an IPv6-only network (the old IPv4-only check called it
    offline). Never raises."""
    if os.name != "nt":
        return "if:?"
    try:
        v4 = _best_interface_v4()
        if v4 is not None and v4[0] == 0 and v4[1]:
            return f"if:{v4[1]}"
        v6 = _best_interface_v6()
        if v6 is not None and v6[0] == 0 and v6[1]:
            return f"if:{v6[1]}"
        # Distinguish "no route" (a real disconnect) from a transient
        # API failure. Calling every transient failure a disconnect made
        # the watcher reset caches and log a false network-loss event.
        # 1168 NOT_FOUND / 1231 NET_UNREACH / 1232 HOST_UNREACH.
        errs = [r[0] for r in (v4, v6) if r is not None and r[0] != 0]
        if errs and all(int(e) in (1168, 1231, 1232) for e in errs):
            return "if:-"
        return "if:?"
    except Exception:  # noqa: BLE001 — location detection is best-effort
        return "if:?"


def dns_servers():
    """DNS servers configured on this machine (sorted unique list).

    Read-only registry view of the per-interface NameServer values.
    Used to DETECT a filtering resolver (Cisco Umbrella / OpenDNS) so the
    user is told why a site is blocked; it never changes DNS settings.
    Never raises; empty when unreadable."""
    sig = network_signature()
    if sig.startswith("dns:"):
        return [s for s in sig[4:].split(",") if s]
    return []


def network_signature():
    """A cheap identity of the CURRENT network: the DNS servers Windows
    has configured per interface (HKLM read, no admin needed), sorted and
    deduplicated. A laptop moving between Wi-Fi, Ethernet and hotspots —
    or one docked/undocked — changes this value, which is the trigger for
    HookIP's per-location cache reset (strategy/DPI memory and DNS caches
    from one location are meaningless — and actively harmful — at the
    next: a remembered 'raw' strategy disables fragmentation exactly on
    the filtered network where it matters, and cached CDN IPs from
    another region refuse connections or fail TLS).
    Returns '' when nothing could be read (no reliable signal)."""
    servers = []
    try:
        import winreg
        base = (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
                r"\Interfaces")
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
            i = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, guid) as k:
                        for vname, _kind in (("DhcpNameServer", winreg.REG_SZ),
                                             ("NameServer", winreg.REG_SZ)):
                            try:
                                val, _t = winreg.QueryValueEx(k, vname)
                            except OSError:
                                continue
                            if not isinstance(val, str):
                                continue
                            for tok in val.replace(",", " ").split():
                                tok = tok.strip().lower()
                                if tok and tok not in servers:
                                    servers.append(tok)
                except OSError:
                    continue
    except OSError:
        return ""
    return "dns:" + ",".join(sorted(servers)) if servers else ""


# ----------------------------------------------------------------------
# WPAD hardening: the 'Automatically detect settings' flag (byte 8, bit
# 0x08 of the DefaultConnectionSettings blob) is a REAL bypass vector.
# WinINET automatic configuration takes PRECEDENCE over a manual proxy:
# on a network that publishes a WPAD proxy/PAC (hotels, offices), a
# manual-mode HookIP could be fully bypassed — traffic flowing to the
# network's proxy while HookIP's UI claims protection. HookIP therefore
# clears the flag while it runs and restores the original state on every
# restore path. PAC mode sets an explicit AutoConfigURL, which outranks
# auto-detect — but the flag is cleared in ALL modes so nothing
# network-published can quietly re-route traffic.
#
# WHY THE WinINET API (and NOT the registry blob): the flag lives in
# byte 8 of the DefaultConnectionSettings blob, but WinINET owns that
# blob and re-serializes it from its IN-MEMORY state — a directly-patched
# blob is silently reverted by the next stale flush (observed live: the
# user's flag came back CLEARED after a restore). The documented
# INTERNET_OPTION_PER_CONNECTION_OPTION path updates WinINET's memory
# AND the registry atomically — no race, user scope, no admin.

CONN_KEY = (r"Software\Microsoft\Windows\CurrentVersion"
            r"\Internet Settings\Connections")
CONN_BLOB_NAME = "DefaultConnectionSettings"
WPAD_BIT = 0x08                       # PROXY_TYPE_AUTO_DETECT / blob byte 8
_CONN_BLOB_KEY = "_connblob"          # backup-payload key: original blob (hex)
_CONN_FLAGS_KEY = "_connflags"        # backup-payload key: original flags (int)
# An external service (warp-svc was observed doing this) may rewrite the
# auto-detect flag shortly AFTER a restore wins the race. A BOUNDED
# re-assert covers that window without fighting the service forever —
# if the flag still drifts after the last check, that is the external
# service's doing and the user's checkbox remains functional.
_WPAD_REASSERT_DELAYS = (3.0, 10.0, 30.0)


def _reassert_wpad(expected_on):
    """Bounded guard: re-apply ONLY the AUTO_DETECT bit when it drifted
    from the state a restore just wrote. Runs on a daemon thread; never
    raises."""
    for _delay in _WPAD_REASSERT_DELAYS:
        try:
            time.sleep(_delay)
            flags = _conn_flags()
            if flags is None or \
                    bool(flags & PROXY_TYPE_AUTO_DETECT) == expected_on:
                return
            _set_conn_flags((flags | WPAD_BIT) if expected_on
                            else (flags & ~WPAD_BIT))
            notify_shell()
        except Exception:              # noqa: BLE001 — a guard must never crash
            return

_WININET = ctypes.WinDLL("wininet", use_last_error=True)
INTERNET_OPTION_PER_CONNECTION_OPTION = 75
INTERNET_PER_CONN_FLAGS = 1
PROXY_TYPE_AUTO_PROXY_URL = 0x04
PROXY_TYPE_AUTO_DETECT = 0x08


class _PerConnValue(ctypes.Union):
    # THE WIN32 CONTRACT (wininet.h): dwValue, pszValue and ftValue are a
    # C UNION and every member is pointer-sized (DWORD_PTR / LPWSTR /
    # FILETIME), so sizeof is 24 on x64 and 16 on x86 - the SAME size for
    # every INTERNET_PER_CONN_* option. dwValue must be c_void_p, not
    # DWORD: a 4-byte member makes Windows write the 32-bit value over
    # pszValue's slot in the SAME list, which is how a "set the flags"
    # call ends up clearing the proxy server instead.
    _fields_ = [("dwValue", ctypes.c_void_p), ("pszValue", wt.LPWSTR),
                ("ftValue", wt.FILETIME)]


class _PerConnOption(ctypes.Structure):
    # DWORD dwOption + 4 bytes of alignment padding, then the 8-byte union:
    # sizeof is 16 on x64 (12 on x86). Windows writes the union at that
    # 8-byte offset - a "tight" 12-byte layout would put the value where
    # the padding belongs and the readback would be garbage.
    _fields_ = [("dwOption", wt.DWORD), ("_pad", wt.DWORD),
                ("Value", _PerConnValue)]


class _PerConnOptionList(ctypes.Structure):
    """INTERNET_PER_CONN_OPTION_LIST. The two DWORDs after pszConnection
    are naturally packed (no padding between them)."""
    _fields_ = [("dwSize", wt.DWORD), ("pszConnection", wt.LPWSTR),
                ("dwOptionCount", wt.DWORD), ("dwOptionError", wt.DWORD),
                ("pOptions", ctypes.POINTER(_PerConnOption))]


def _conn_flags():
    """Current INTERNET_PER_CONN_FLAGS for the default (LAN) connection —
    the authoritative source of the auto-detect state (None when the API
    is unavailable/failed; the blob byte is the fallback)."""
    return _query_perconn_flag(INTERNET_PER_CONN_FLAGS)


def _query_perconn_flag(option):
    """One INTERNET_PER_CONN_* value via the WinINET API, or None.

    The query fills the option the caller asks for - hardcoding FLAGS
    here returned the flags for every option.
    """
    try:
        opt = _PerConnOption()
        opt.dwOption = int(option)
        lst = _PerConnOptionList()
        lst.dwSize = ctypes.sizeof(lst)
        lst.pszConnection = None            # the default/LAN connection
        lst.dwOptionCount = 1
        lst.pOptions = ctypes.pointer(opt)
        size = wt.DWORD(ctypes.sizeof(lst))
        if _WININET.InternetQueryOptionW(None, INTERNET_OPTION_PER_CONNECTION_OPTION,
                                         ctypes.byref(lst), ctypes.byref(size)):
            return int(opt.Value.dwValue or 0)
    except Exception:                      # noqa: BLE001 — never crash on flags
        pass
    return None


def _set_conn_flags(flags):
    """Write the connection flags via the WinINET API — updates WinINET's
    in-memory state AND the registry in one step (no stale-flush race).
    Returns True when the call succeeded."""
    try:
        opt = _PerConnOption()
        opt.dwOption = INTERNET_PER_CONN_FLAGS
        opt.Value.dwValue = int(flags) & 0xFFFFFFFF
        lst = _PerConnOptionList()
        lst.dwSize = ctypes.sizeof(lst)
        lst.pszConnection = None
        lst.dwOptionCount = 1
        lst.pOptions = ctypes.pointer(opt)
        ok = _WININET.InternetSetOptionW(
            None, INTERNET_OPTION_PER_CONNECTION_OPTION,
            ctypes.byref(lst), wt.DWORD(ctypes.sizeof(lst)))
        return bool(ok)
    except Exception:                      # noqa: BLE001 — never crash on flags
        return False


def _read_conn_blob():
    """The DefaultConnectionSettings binary blob (None when missing).
    Kept for the encrypted backup and the plaintext recovery script —
    the FLAG itself is managed through the WinINET API."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONN_KEY) as k:
            v, _typ = winreg.QueryValueEx(k, CONN_BLOB_NAME)
        return bytes(v) if isinstance(v, (bytes, bytearray)) else None
    except OSError:
        return None


def _blob_wpad_on(blob):
    return bool(blob and len(blob) > 8 and (blob[8] & WPAD_BIT))


def _write_conn_blob(blob):
    """Restore the ORIGINAL blob verbatim (backup/recovery-script paths
    only — best-effort fidelity; the FLAG is restored via the API)."""
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, CONN_KEY,
                                0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, CONN_BLOB_NAME, 0, winreg.REG_BINARY,
                              bytes(blob))
    except OSError:
        pass


def read_wpad_detect():
    """Is 'Automatically detect settings' (WPAD) currently ON?
    Authoritative source: the WinINET connection flags; the blob byte is
    the fallback when the API query fails. Never raises."""
    flags = _conn_flags()
    if flags is not None:
        return bool(flags & PROXY_TYPE_AUTO_DETECT)
    return _blob_wpad_on(_read_conn_blob())


def clear_wpad_bit():
    """Turn the WPAD auto-detect flag OFF through the WinINET API (only
    the AUTO_DETECT bit is touched; every other flag is preserved).
    Call ONLY after a successful backup(): the original flags live in
    the encrypted backup and are written back by every restore path.
    Returns True when a change was made."""
    flags = _conn_flags()
    if flags is None or not (flags & PROXY_TYPE_AUTO_DETECT):
        return False
    if not _set_conn_flags(flags & ~PROXY_TYPE_AUTO_DETECT):
        return False
    notify_shell()
    return True


def _winhttp_default_proxy_read():
    """Language-neutral WinHTTP default proxy read WITH the failure state:
    ("configured", proxy) | ("direct", None) | ("unknown", None).

    LANGUAGE-NEUTRAL ON PURPOSE: `netsh winhttp show proxy` prints the
    label "Proxy Server" only on an English Windows. The old code parsed
    that text, so on a localized Windows a CONFIGURED service-level proxy
    was read as 'none' - the Start warning, the toast and the Diagnostics
    row all stayed silent while every WinHTTP app bypassed HookIP.
    WinHttpGetDefaultProxyConfiguration reads the same WinHttp\\Parameters
    registry values with no text at all (returns WINHTTP_PROXY_INFO; the
    two strings are GlobalAlloc'd and freed here).

    KEEPING "unknown" SEPARATE FROM "direct" IS THE POINT: the old helper
    collapsed every API failure into None, so Diagnostics printed OK
    "none configured (or the settings could not be read)" even when it
    had not measured anything. The caller can now report the reading
    failure instead of claiming a clean direct configuration.
    """
    try:
        class _WPI(ctypes.Structure):
            _fields_ = [("dwAccessType", wt.DWORD),
                        ("lpszProxy", ctypes.c_void_p),
                        ("lpszProxyBypass", ctypes.c_void_p)]
        wh = ctypes.WinDLL("winhttp", use_last_error=True)
        fn = wh.WinHttpGetDefaultProxyConfiguration
        fn.argtypes = [ctypes.POINTER(_WPI)]
        fn.restype = wt.BOOL
        info = _WPI()
        ok = fn(ctypes.byref(info))
        try:
            if not ok:
                return ("unknown", None)
            # 1 = NO_PROXY, 3 = NAMED_PROXY; anything else (0 default,
            # 4 automatic) means WinHTTP is not pinned to a named proxy.
            if info.dwAccessType != 3:
                return ("direct", None)
            if not info.lpszProxy:
                return ("direct", None)
            proxy = (ctypes.wstring_at(info.lpszProxy) or "").strip()
            if not proxy or proxy in ("-1", "0"):
                return ("direct", None)
            # Only the proxy server list is returned: the bypass list
            # narrows what goes through that proxy and does not change
            # which WinHTTP apps are routed around HookIP.
            return ("configured", proxy)
        finally:
            try:
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.GlobalFree.argtypes = [ctypes.c_void_p]
                k32.GlobalFree.restype = ctypes.c_void_p
                for ptr in (info.lpszProxy, info.lpszProxyBypass):
                    if ptr:
                        k32.GlobalFree(ctypes.c_void_p(ptr))
            except Exception:      # noqa: BLE001 — leak-free is best-effort
                pass
    except Exception:  # noqa: BLE001 — diagnostics are best-effort
        return ("unknown", None)


def _winhttp_default_proxy():
    """The registry-backed WinHTTP service proxy string, or None when it
    is direct / unavailable. Never raises. Wrapper over
    _winhttp_default_proxy_read() for callers that only need the value."""
    state, proxy = _winhttp_default_proxy_read()
    return proxy if state == "configured" else None


def _winhttp_netsh_read():
    """("configured", proxy) | ("direct", None) | ("unknown", None) from
    `netsh winhttp show proxy`. WINHTTP -1/0 MEANS DIRECT: Windows stores
    the ASCII value "-1" there after `netsh winhttp reset proxy`, which
    its own reader treats as 'no proxy' - warning about it was a false
    alarm on every clean school image. A non-zero exit, a missing netsh
    or unparseable text is "unknown", never "direct"."""
    try:
        r = subprocess.run(
            ["netsh", "winhttp", "show", "proxy"],
            capture_output=True, text=True, timeout=10,
            creationflags=0x08000000)   # CREATE_NO_WINDOW
        if r.returncode != 0:
            return ("unknown", None)
        out = str(r.stdout or "")
        for line in out.splitlines():
            if "Proxy Server" in line and ":" in line:
                val = line.split(":", 1)[1].strip()
                if val in ("-1", "0"):
                    return ("direct", None)
                return ("configured", val or "configured")
        low = out.lower()
        if "direct access" in low or "no proxy server" in low:
            return ("direct", None)
        return ("unknown", None)
    except Exception:  # noqa: BLE001 — diagnostics are best-effort
        return ("unknown", None)


def winhttp_proxy_read():
    """(state, value) for the service-level WinHTTP proxy:
    ("configured", proxy) | ("direct", None) | ("unknown", None).

    The Diagnostics row uses this so a reading failure is reported as
    unknown/info instead of a false OK 'none configured'. The Start
    weak-spot probe keeps using winhttp_proxy_string() and stays silent
    on direct OR unknown (only a POSITIVE configuration warns)."""
    try:
        state, val = _winhttp_default_proxy_read()
    except Exception:  # noqa: BLE001 — diagnostics are best-effort
        state, val = "unknown", None
    if state == "configured" and val:
        return ("configured", str(val))
    if state == "direct":
        return ("direct", None)
    return _winhttp_netsh_read()


def winhttp_proxy_string():
    """The WinHTTP (SERVICE-level) proxy as a short string, or None when
    direct or undeterminable. HookIP sets the per-USER WinINET proxy —
    apps that use the WinHTTP service proxy instead (some games,
    launchers, background services) bypass HookIP entirely and go
    straight into the network's filter. Best-effort: never raises.
    Only POSITIVE matches warn: a direct (or unreadable) WinHTTP
    configuration stays silent rather than warn falsely.

    API FIRST, netsh AS FALLBACK: WinHttpGetDefaultProxyConfiguration is
    locale-free, so a translated Windows cannot hide a configured proxy.
    The netsh text parse stays as the fallback for a host where the API
    returns NOTHING USABLE (the three-state reader distinguishes "direct"
    from "unknown": an API direct answer must not spawn netsh just to
    re-ask a localized text parser).

    WINHTTP -1 MEANS DIRECT: Windows writes the service proxy into
    HKLM\\...\\Services\\CurrentControlSet\\Services\\WinHttp?\\...
    \\Parameters\\ProxyServer, and `netsh winhttp reset proxy` stores the
    ASCII value "-1" there, which its own reader treats as 'no proxy'.
    A check for a non-empty value would therefore warn that the WinHTTP
    proxy "is set to -1" at the top of every clean school image — a false
    alarm that sends the user to an admin command that changes nothing.
    """
    try:
        state, val = _winhttp_default_proxy_read()
    except Exception:  # noqa: BLE001 — diagnostics are best-effort
        state, val = "unknown", None
    if state == "configured" and val:
        return str(val)
    if state == "direct":
        return None
    state, val = _winhttp_netsh_read()
    return val if state == "configured" else None


def _winhttp_targets(value):
    """The local (loopback) proxy ports named by a WinHTTP proxy string.
    Understands the forms Windows stores and netsh prints: "host:port",
    "http=host:port;https=host:port" (per scheme), "host:port;host2:port2"
    and space-separated lists, with or without a scheme prefix. Remote
    entries are skipped (not probed). Never raises; [] when nothing local
    is named."""
    out = []
    raw = str(value or "").strip()
    if not raw or raw.lower() in ("direct", "-1", "0"):
        return out
    for chunk in raw.replace(",", ";").replace(" ", ";").split(";"):
        c = chunk.strip()
        if not c:
            continue
        if "=" in c:
            c = c.split("=", 1)[1].strip()
        low = c.lower()
        for pre in ("https://", "http://", "socks5://", "socks4://",
                    "socks://"):
            if low.startswith(pre):
                c = c[len(pre):]
                break
        c = c.split("/", 1)[0].strip()
        if not c:
            continue
        host, sep, port = c.rpartition(":")
        if not sep or not port.isdigit():
            host, port = c, "8080"
        host = host.strip("[]").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            continue
        try:
            p = int(port)
        except ValueError:
            continue
        if 1 <= p <= 65535:
            out.append(p)
    return out


def winhttp_target_dead(value):
    """True when a WinHTTP 'Proxy Server' string points at something that
    is NOT accepting connections right now. A STALE entry (an old
    HookIP/VPN/Fiddler proxy that is gone) makes every WinHTTP client —
    game launchers, updaters, some Microsoft components — fail with
    'connection refused' while the system proxy is perfectly fine;
    naming that is the difference between a diagnosable cause and an
    app that 'just refuses to connect'. Local targets are probed over
    TCP; a REMOTE proxy host is not probed (touching the network from a
    diagnostics thread is not free) — only a syntax form it can judge.
    Best-effort: never raises, False when unsure.

    EVERY FORM WINDOWS STORES IS PARSED: the old split on ';' then
    rpartition(':') kept the "http=" scheme prefix (the form the WinHTTP
    API returns and `netsh winhttp set proxy` writes: "http=host:port;
    https=host:port"), so the host compared as "http=127.0.0.1" and a DEAD
    local upstream was reported as remote-and-unknown. True only when at
    least one local target was found and NONE of them accepts a
    connection."""
    try:
        ports = _winhttp_targets(value)
        if not ports:
            return False
        # one probe per distinct port: the per-scheme form repeats the
        # same local address under http= and https=
        for port in dict.fromkeys(ports):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            try:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    return False
            finally:
                try:
                    s.close()
                except OSError:
                    pass
        return True
    except Exception: # noqa: BLE001 — diagnostics are best-effort
        return False


_PORT_CACHE_LOCK = __import__("threading").Lock()
#: port -> (live, when). A LIVE verdict is trusted for a while (that is
#: what stops the probe from filling the peer's accept queue); a DEAD one
#: is forgotten fast, because a proxy that starts listening must be
#: noticed before any caller concludes it must "fix" the user's settings.
_PORT_CACHE: dict = {}
_PORT_CACHE_TTL = 1.5          # seconds, for a LIVE verdict
_PORT_CACHE_TTL_DEAD = 0.25    # seconds, for a DEAD verdict
_TCP4_ROW_TYPE = None          # MIB_TCPROW_OWNER_PID, built once
_TCP6_ROW_TYPE = None          # MIB_TCP6ROW_OWNER_PID, built once


def _tcp_listen_row_types():
    """The IPv4 and IPv6 listener row structures, defined ONCE per process."""
    global _TCP4_ROW_TYPE, _TCP6_ROW_TYPE
    if _TCP4_ROW_TYPE is None:
        class _Row4(ctypes.Structure):
            _fields_ = [("dwState", wt.DWORD), ("dwLocalAddr", wt.DWORD),
                        ("dwLocalPort", wt.DWORD), ("dwRemoteAddr", wt.DWORD),
                        ("dwRemotePort", wt.DWORD), ("dwOwningPid", wt.DWORD)]

        class _Row6(ctypes.Structure):
            _fields_ = [("ucLocalAddr", ctypes.c_ubyte * 16),
                        ("dwLocalScopeId", wt.DWORD),
                        ("dwLocalPort", wt.DWORD),
                        ("ucRemoteAddr", ctypes.c_ubyte * 16),
                        ("dwRemoteScopeId", wt.DWORD),
                        ("dwRemotePort", wt.DWORD),
                        ("dwState", wt.DWORD),
                        ("dwOwningPid", wt.DWORD)]

        _TCP4_ROW_TYPE = _Row4
        _TCP6_ROW_TYPE = _Row6
    return _TCP4_ROW_TYPE, _TCP6_ROW_TYPE


def _tcp_listener_rows(iphlp, family, row_type):
    """(rows, count, keepalive) from GetExtendedTcpTable OWNER_PID_LISTENER,
    or None when the table cannot be read."""
    size = wt.DWORD(0)
    fn = iphlp.GetExtendedTcpTable
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL,
                   wt.ULONG, ctypes.c_int, wt.ULONG]
    fn.restype = wt.DWORD
    rc = int(fn(None, ctypes.byref(size), False, family, 3, 0))
    if rc not in (0, 122):                 # 122 = ERROR_INSUFFICIENT_BUFFER
        return None
    buf = ctypes.create_string_buffer(max(int(size.value), 8))
    rc = int(fn(ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size),
                False, family, 3, 0))
    if rc != 0:
        return None
    count = int(ctypes.cast(buf, ctypes.POINTER(wt.DWORD)).contents.value)
    if count > int(size.value) // ctypes.sizeof(row_type):
        return None                        # implausible: do not trust it
    rows = ctypes.cast(ctypes.byref(buf, ctypes.sizeof(wt.DWORD)),
                       ctypes.POINTER(row_type))
    return rows, count, buf


def forget_port_probe(port=None):
    """Drop the cached liveness verdict for `port` (or all of them).

    Called when HookIP's own listener starts or stops: the cached verdict
    describes the port BEFORE that change, and a "dead" entry left there
    would make the very next check report a brand-new listener as gone.
    """
    with _PORT_CACHE_LOCK:
        if port is None:
            _PORT_CACHE.clear()
        else:
            try:
                _PORT_CACHE.pop(int(port), None)
            except (TypeError, ValueError):
                _PORT_CACHE.clear()


def _loopback_port_bound(port):
    """True/False when Windows can tell us whether 127.0.0.1:<port> is in
    LISTEN, None when the TCP table cannot be read.

    Reads BOTH TCP listener tables (IPv4 + IPv6) with GetExtendedTcpTable —
    no connection is opened, so this can never queue anything in a proxy's
    accept backlog (see proxy_port_listening for why that mattered). The old
    IPv4-only table missed an IPv6 loopback/wildcard listener on the same
    port; dual-stack sockets show a 0.0.0.0 row in the IPv4 table too. Loopback
    only: this answers "is the port I am about to judge bound", never "is the
    host up"."""
    try:
        want = int(port)
        iphlp = ctypes.WinDLL("iphlpapi.dll")
        row4_t, row6_t = _tcp_listen_row_types()
        got4 = _tcp_listener_rows(iphlp, 2, row4_t)       # AF_INET
        if got4 is not None:
            rows, count, _keep4 = got4
            for i in range(count):
                row = rows[i]
                if row.dwState != 2:      # MIB_TCP_STATE_LISTEN
                    continue
                bound_port = ((row.dwLocalPort & 0xFF) << 8) | (
                    (row.dwLocalPort >> 8) & 0xFF)
                if bound_port != want:
                    continue
                addr = row.dwLocalAddr
                # loopback (127.0.0.0/8) or ANY (0.0.0.0): both reachable
                # at 127.0.0.1:<port>, which is what callers ask
                if addr == 0 or (addr & 0xFF) == 127:
                    return True
        got6 = _tcp_listener_rows(iphlp, 23, row6_t)      # AF_INET6
        if got6 is not None:
            rows6, count6, _keep6 = got6
            for i in range(count6):
                row = rows6[i]
                if row.dwState != 2:
                    continue
                bound_port = ((row.dwLocalPort & 0xFF) << 8) | (
                    (row.dwLocalPort >> 8) & 0xFF)
                if bound_port != want:
                    continue
                addr = bytes(row.ucLocalAddr)
                # :: (wildcard) or ::1 (loopback) on the same port
                if addr == b"\x00" * 16 or addr == b"\x00" * 15 + b"\x01":
                    return True
        if got4 is None or got6 is None:
            return None                    # a family unreadable: probe
        return False
    except Exception:      # noqa: BLE001 - fall back to the connect probe
        return None


def proxy_port_listening(port):
    """Is anything accepting TCP connections on 127.0.0.1:<port>?

    The accept-death emergency path needs this to tell 'our listener is
    gone and NOTHING replaced it' (restore the user's internet) from
    'our listener died but another proxy took the port' (leave the
    system proxy alone — it may be the other tool's config). A probe
    FAILURE returns False (restore): a broken internet is recoverable
    by a restore; a silently left dead proxy is not.

    A CONNECT PROBE LEAVES A CONNECTION BEHIND, and that made a LIVE
    proxy read as DEAD. Each call completed a handshake into the peer's
    accept queue and then dropped it; nothing on the far side accepts
    just to be probed, so those half-open entries pile up. Once the
    queue is full the kernel refuses new SYNs and connect_ex starts
    failing — measured on a never-accepting listener with a 1-slot
    backlog: True, then False, False, False... and on a real backlog of
    8 the ninth probe failed. Every caller then acted on a false verdict:
    the dead-entry rescue would clear a WORKING Clash/Fiddler proxy,
    accept-death would report a healthy listener as gone, and the
    identity probe would say 'none' for a live impostor check.

    A connect still tells us "something is bound and listening" — but
    only the FIRST one can, so remember the verdict briefly and let the
    cache absorb the repeat reads the guard ticks make (they ask several
    times a second). A dead port still reports dead as soon as the short
    cache expires.

    ASK THE OS FIRST. A connect fails for reasons that have nothing to do
    with a dead listener: a full accept queue (the backlog case above), a
    listening socket that is momentarily not accepting, a peer mid-start.
    The question callers actually ask is "is anything BOUND and
    LISTENING", and Windows answers that directly from the TCP table —
    no connection is opened, nothing is queued, and a busy proxy cannot
    be mistaken for a dead one. The connect probe is kept only as a
    fallback for when the table cannot be read."""
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return False
    now = time.time()
    with _PORT_CACHE_LOCK:
        hit = _PORT_CACHE.get(port_i)
        if hit is not None:
            ttl = _PORT_CACHE_TTL if hit[0] else _PORT_CACHE_TTL_DEAD
            if now - hit[1] < ttl:
                return hit[0]
    bound = _loopback_port_bound(port_i)
    if bound is not None:
        with _PORT_CACHE_LOCK:
            if len(_PORT_CACHE) > 32:
                _PORT_CACHE.clear()
            _PORT_CACHE[port_i] = (bound, now)
        return bound
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # a SHORT timeout: this runs on the UI thread's guard ticks, and an
    # unroutable/filtered loopback connect must not stall a frame
    s.settimeout(0.3)
    try:
        live = s.connect_ex(("127.0.0.1", port_i)) == 0
    except OSError:
        live = False
    finally:
        try:
            s.close()
        except OSError:
            pass
    with _PORT_CACHE_LOCK:
        if len(_PORT_CACHE) > 32:
            _PORT_CACHE.clear()
        _PORT_CACHE[port_i] = (live, now)
    return live


def proxy_identity(port, token, timeout=0.4):
    """'ours' | 'none' | 'foreign' - who is listening on our port?

    A random challenge is sent on ``/.hookip-alive?n=<nonce>`` and HookIP
    answers with ``hookip <HMAC-SHA256(token, nonce)>``. The token is
    NEVER sent on the wire: a local impostor that ignores the request and
    returns the old constant ``hookip\\n`` now fails. Honest limit: the
    token still lives in this process (and, in PAC/both mode, in the HKCU
    PAC URL); a same-user tool that can read it or inspect HookIP's memory
    can mimic the reply, so this detects a replaced listener, not a
    debugger.

    Returns 'none' when nothing listens, 'ours' on the exact HMAC reply,
    else 'foreign'. Never raises - a probe must not break a guard tick.
    """
    tok = str(token or "")
    if not tok:
        return "none"
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return "none"
    import hashlib as _hashlib
    import hmac as _hmac
    import secrets as _secrets
    nonce = _secrets.token_hex(16)
    expected = ("hookip " + _hmac.new(tok.encode("utf-8", "replace"),
                                      nonce.encode("ascii"),
                                      _hashlib.sha256).hexdigest() + "\n")
    expect_b = expected.encode("ascii")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # TWO BUDGETS. The CONNECT and the FIRST BYTE get the short one; only a
    # listener that has STARTED answering earns the longer reply budget.
    # Measured (standard user): a silent squatter - accepts, never answers -
    # held the caller for the whole timeout, 403-414 ms with timeout=0.4,
    # because `settimeout(timeout)` ran again before the first `recv`.
    # HookIP's own listener answers in 0.3-0.7 ms, so a reply that has not
    # started after ~150 ms is not ours. Now: ours 0.3-0.8 ms, silent
    # 139-157 ms, headers-then-silence bounded at ~217 ms.
    _short = min(0.15, max(0.05, float(timeout) / 3.0))
    s.settimeout(_short)
    try:
        if s.connect_ex(("127.0.0.1", port_i)) != 0:
            return "none"
        s.setblocking(True)          # a blocking socket, never a poll loop
        s.settimeout(_short)          # (and re-arm it after connect_ex)
        s.sendall(b"GET /.hookip-alive?n=" + nonce.encode("ascii")
                  + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Connection: close\r\n\r\n")
        # 1) the FIRST byte has the short budget (see above)
        try:
            part = s.recv(256)
        except OSError:
            return "foreign"          # silence: not our listener
        if not part:
            return "foreign"          # closed without answering
        data = part
        # 2) a genuine reply keeps the caller's timeout, capped at 0.2 s.
        # It is tiny (~140 bytes); a server that sends headers and then
        # goes quiet is as foreign as a silent one.
        s.settimeout(min(float(timeout), 0.2))
        _reply_deadline = time.time() + min(float(timeout), 0.2)
        while b"\r\n\r\n" not in data or len(
                data.split(b"\r\n\r\n", 1)[-1]) < len(expect_b):
            if time.time() >= _reply_deadline or len(data) > 4096:
                break
            try:
                part = s.recv(256)
            except OSError:
                break                 # went quiet: not ours
            if not part:
                break
            data += part
        head, sep, body = data.partition(b"\r\n\r\n")
        if not sep:
            return "foreign"
        status = head.split(b"\r\n", 1)[0]
        if len(status.split(b" ")) < 2 or status.split(b" ")[1] != b"200":
            return "foreign"
        return "ours" if body == expect_b else "foreign"
    except OSError:
        return "foreign"
    finally:
        try:
            s.close()
        except OSError:
            pass


def _wheel_registry_fingerprint():
    """Everything in the WinINET registry key besides the four proxy
    values: AutoDetect, the connection blob, the migrator flags.

    HookIP deliberately writes ONLY ProxyEnable/ProxyServer/ProxyOverride/
    AutoConfigURL. A policy client, a VPN client or "set a proxy for me"
    tool can turn "Automatically detect settings" (AutoDetect=1) back on
    while HookIP runs - AutoDetect makes WinINET bypass the manual
    proxy for WPAD even though ProxyEnable is still 1, which looks like
    "HookIP is running but apps go direct". HookIP cannot switch it off
    (that is the user's own setting), so it must SAY so. Returns a
    stable tuple (sorted name/value pairs) or None when unreadable.
    """
    try:
        out = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH) as k:
            i = 0
            while True:
                try:
                    name, value, _typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                if name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                            "AutoConfigURL"):
                    continue
                out.append((name, repr(value)))
        return tuple(sorted(out))
    except OSError:
        return None


def active_proxy_mechanism(vals=None):
    """WHICH system-proxy mechanism Windows will actually use, in plain
    words: 'pac', 'auto-detect', 'manual', 'direct' or 'mixed'.

    The precedence matters and is what users get wrong: an AutoConfigURL
    (PAC) outranks a manual ProxyServer, and "automatically detect
    settings" (AutoDetect = 1, or PPTP/DIAL/LAN auto-proxy bits in the
    flags) outranks a manual proxy too. A VOLATILE value: computed on
    demand, never trusted from a snapshot.
    """
    v = read_current() if vals is None else vals
    acu = str(v.get("AutoConfigURL") or "")
    flags = _conn_flags()
    auto = bool(flags is not None and
                flags & (PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT))
    try:
        # close the key handle: OpenKey inline in QueryValueEx leaked one
        # registry handle on every drift-check tick for the whole session
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH) as _k:
            auto_detect = bool(winreg.QueryValueEx(_k, "AutoDetect")[0])
    except OSError:
        auto_detect = False
    manual = bool(v.get("ProxyEnable") and v.get("ProxyServer"))
    mech = set()
    if acu:
        mech.add("pac")
    if auto or auto_detect:
        mech.add("auto-detect")
    if manual:
        mech.add("manual")
    if not mech:
        return "direct"
    return mech.pop() if len(mech) == 1 else "mixed"


def wpad_would_bypass(vals=None):
    """True when Windows is told to AUTO-DETECT a proxy (WPAD) - which
    outranks HookIP's manual/PAC values for any app that consults the
    system proxy. Used for an honest warning, never to change the
    setting."""
    v = read_current() if vals is None else vals
    acu = str(v.get("AutoConfigURL") or "")
    flags = _conn_flags()
    auto_flag = bool(flags is not None and
                     flags & (PROXY_TYPE_AUTO_PROXY_URL |
                              PROXY_TYPE_AUTO_DETECT))
    reg = False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH) as k:
            reg = bool(winreg.QueryValueEx(k, "AutoDetect")[0])
    except OSError:
        reg = False
    return bool((auto_flag or reg) and not acu)


# ----------------------------------------------------------------------
# MACHINE-LEVEL PROXY POLICY: the second way Windows stops reading
# HookIP's per-user proxy
# ----------------------------------------------------------------------
_POLICY_INET_KEY = (
    r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings")


def _hive_values(hive, subkey):
    """Every value under hive\\subkey as {name: value}; {} when unreadable."""
    out: dict[str, Any] = {}
    try:
        with winreg.OpenKey(hive, subkey) as k:
            i = 0
            while True:
                try:
                    name, value, _typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                i += 1
                out[str(name)] = value
    except OSError:
        return {}
    return out


def machine_proxy_policy():
    """Machine-level Windows proxy settings that OUTRANK HookIP's proxy.

    HookIP writes the PER-USER WinINET proxy (HKCU\\...\\Internet
    Settings). Windows ignores those values for every app that follows
    the system proxy in two machine-level cases a standard user cannot
    change (zero-admin: HookIP never writes HKLM):

      1. Policy "Make proxy settings per-machine (rather than per-user)"
         (ProxySettingsPerUser = 0): WinINET reads the proxy from
         HKLM\\...\\Internet Settings instead, so HookIP's manual / PAC
         values are never used - the registry HookIP wrote still looks
         perfect while browsers go direct or to another proxy.
      2. A POLICY proxy (AutoConfigURL or ProxyEnable + ProxyServer under
         the Internet Settings policy key): a policy outranks the user
         setting, so a policy PAC or manual proxy wins over HookIP.

    Read-only, never raises; an unreadable key counts as "no policy".
    Returns a dict:
      per_machine    bool  ProxySettingsPerUser = 0 is in force
      policy_pac     str   policy AutoConfigURL ("" when none)
      policy_proxy   str   policy ProxyServer while ProxyEnable is on
      machine_pac    str   HKLM Internet Settings AutoConfigURL (only
                           effective when per_machine)
      machine_proxy  str   HKLM manual proxy, ProxyEnable on (only
                           effective when per_machine)
      blocks_hookip  bool  Windows will NOT read HookIP's HKCU values
    """
    out: dict[str, Any] = {
        "per_machine": False, "policy_pac": "", "policy_proxy": "",
        "machine_pac": "", "machine_proxy": "", "blocks_hookip": False}
    try:
        pol = _hive_values(winreg.HKEY_LOCAL_MACHINE, _POLICY_INET_KEY)
        pol_u = _hive_values(winreg.HKEY_CURRENT_USER, _POLICY_INET_KEY)
    except Exception:      # noqa: BLE001 - a diagnostic must never raise
        return out
    ppu = pol.get("ProxySettingsPerUser",
                  pol_u.get("ProxySettingsPerUser"))
    try:
        per_machine = ppu is not None and int(ppu) == 0
    except (TypeError, ValueError):
        per_machine = False
    out["per_machine"] = per_machine
    for d in (pol, pol_u):
        acu = str(d.get("AutoConfigURL") or "").strip()
        if acu and not out["policy_pac"]:
            out["policy_pac"] = acu
        try:
            on = int(d.get("ProxyEnable", 0) or 0)
        except (TypeError, ValueError):
            on = 0
        srv = str(d.get("ProxyServer") or "").strip()
        if on and srv and not out["policy_proxy"]:
            out["policy_proxy"] = srv
    if per_machine:
        try:
            mach = _hive_values(winreg.HKEY_LOCAL_MACHINE, KEY_PATH)
            out["machine_pac"] = str(mach.get("AutoConfigURL") or "").strip()
            try:
                on = int(mach.get("ProxyEnable", 0) or 0)
            except (TypeError, ValueError):
                on = 0
            if on:
                out["machine_proxy"] = str(
                    mach.get("ProxyServer") or "").strip()
        except Exception:      # noqa: BLE001 - "never raises" is the contract
            pass
    out["blocks_hookip"] = bool(
        out["policy_pac"] or out["policy_proxy"] or per_machine)
    return out


def machine_proxy_policy_note(info, port=None):
    """One plain-language line for machine_proxy_policy()'s dict, or ''
    when nothing overrides HookIP. Shared by the Start warning, the
    per-tick guard and Diagnostics so all three say the same thing."""
    if not isinstance(info, dict) or not info.get("blocks_hookip"):
        return ""
    parts = []
    if info.get("policy_pac"):
        parts.append("a policy PAC script (" + mask_proxy(
            str(info["policy_pac"])) + ") outranks the per-user proxy")
    if info.get("policy_proxy"):
        parts.append("a policy proxy (" + mask_proxy(
            str(info["policy_proxy"])) + ") outranks the per-user proxy")
    if info.get("per_machine"):
        eff = info.get("machine_pac") or info.get("machine_proxy") or ""
        parts.append(
            "Windows is set to use PER-MACHINE proxy settings "
            "(ProxySettingsPerUser=0) and reads HKLM\\...\\Internet "
            "Settings, not the per-user setting HookIP writes"
            + (" — the machine proxy is " + mask_proxy(str(eff)) if eff
               else " — the machine setting is empty, so apps go DIRECT"))
    try:
        where = ("127.0.0.1:" + str(int(port))) if port else (
            "127.0.0.1:<HookIP's port>")
    except (TypeError, ValueError):
        where = "127.0.0.1:<HookIP's port>"
    return ("Windows ignores HookIP's per-user proxy: " + "; ".join(parts)
            + ". A standard account cannot change a machine policy — ask "
            "whoever manages this PC, or point an app at " + where
            + " in its own proxy setting.")


def read_current():
    vals = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH) as k:
            for name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
                try:
                    vals[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    vals[name] = None
    except OSError:
        pass
    return vals


# "this key held NO value" marker inside a backup payload. A restore that
# used to read the absent key as "delete it" turned a system proxy the
# user keeps DISABLED (ProxyEnable=0 with the server URL still stored)
# into no proxy at all - "restore to internet did not follow my settings".
_ABSENT = "\x00absent"


def _write(vals):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, KEY_PATH) as k:
        for name in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
            v = vals.get(name)
            if v == _ABSENT:
                # the snapshot PROVED the key was absent: delete it
                try:
                    winreg.DeleteValue(k, name)
                except OSError:
                    pass
            elif v is None:
                # UNKNOWN in this backup (legacy format, or a value-only
                # restore.cmd line): leave the registry as it is. Deleting
                # on a maybe is what wiped the user's stored values.
                continue
            elif v == "":
                # WINDOWS FOLDS AN EMPTY VALUE AWAY - see the note after the
                # ProxyEnable write below, which is where it is settled.
                continue
            else:
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(v))
        enable = 1 if vals.get("ProxyEnable") else 0
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, enable)
        # ------------------------------------------------------------------
        # A PRESENT-BUT-EMPTY VALUE MUST SURVIVE THE RESTORE.
        #
        # `ProxyServer: ""` means "the user keeps a stored server with the
        # proxy switched off" - a real, common setting - and it is NOT the
        # same as "no value at all". Writing it BEFORE ProxyEnable lost it:
        # SetValueEx(name, "", REG_SZ) on a value that was non-empty a
        # moment ago left it ABSENT (measured 10 of 10), and the suite's
        # self-check showed before={'ProxyServer': ''} after=<absent>.
        #
        # What actually works, measured on this machine:
        #   - write it AFTER ProxyEnable, not before      5 of 5 kept
        #     (before ProxyEnable: 0 of 5)
        #   - repeat it 10 ms apart inside the same handle 5 of 5
        #     (back to back is folded into the first write: 0 of 5)
        #   - delete-then-write, REG_EXPAND_SZ, a long pause: all 0 of 5
        # Never trust QueryValueEx on a handle we are writing - it returns a
        # cached copy, so an in-handle "verify" passed while the real value
        # was still being folded away.
        # ------------------------------------------------------------------
        for name in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
            if vals.get(name) != "":
                continue
            for _attempt in range(3):
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, "")
                time.sleep(0.012)
    # restore path: write the ORIGINAL DefaultConnectionSettings blob back
    # verbatim (it carries the WPAD auto-detect flag the apply side
    # cleared). Absent in legacy backups — the flag was never cleared by
    # old versions, so there is nothing to restore.
    blob = vals.get(_CONN_BLOB_KEY)
    if blob:
        try:
            _write_conn_blob(bytes.fromhex(str(blob)))
        except (ValueError, TypeError, OSError):
            pass
    # the WPAD flag is restored through the WinINET API (atomic with
    # WinINET's memory — a registry blob write alone gets reverted by the
    # next stale flush). Legacy backups carry neither key: old versions
    # never cleared the flag, so there is nothing to restore.
    flags = vals.get(_CONN_FLAGS_KEY)
    if flags is None and blob:
        try:                           # legacy-with-blob: derive from byte 8
            cur = _conn_flags()
            if cur is not None:
                on = bool(bytes.fromhex(str(blob))[8:9][0] & WPAD_BIT) \
                    if len(bytes.fromhex(str(blob))) > 8 else False
                flags = (cur | WPAD_BIT) if on else (cur & ~WPAD_BIT)
        except (ValueError, TypeError, OSError, IndexError):
            flags = None
    if flags is not None:
        try:
            _set_conn_flags(int(flags))
            # bounded re-assert: an external service may rewrite the flag
            # within seconds of the restore (warp-svc did in testing)
            threading.Thread(
                target=_reassert_wpad,
                args=(bool(int(flags) & PROXY_TYPE_AUTO_DETECT),),
                daemon=True).start()
        except (ValueError, TypeError):
            pass
    notify_shell()


def notify_shell():
    """Tell running apps that proxy settings changed.

    Two mechanisms, because different apps listen to different things:
    - wininet!InternetSetOptionW (SETTINGS_CHANGED + REFRESH): what WinINET
      clients (Microsoft Store, mail, many desktop apps) actually need —
      without it they keep their old proxy state and refuse to connect
    - WM_SETTINGCHANGE broadcast: everything else
    """
    try:
        wininet = ctypes.windll.wininet
        INTERNET_OPTION_SETTINGS_CHANGED = 39
        INTERNET_OPTION_REFRESH = 37
        wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
    except Exception:
        pass

    def _send():
        try:
            ctypes.windll.user32.SendMessageTimeoutW(
                HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Internet Settings",
                0x0002, 3000, None)
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()


def _split_prefix(seg):
    """('scheme://' or 'scheme=' prefix, remainder) — so the scheme colon
    is never mistaken for the user:pass separator."""
    import re
    m = re.match(r"^(\w+://|\w+=)(.*)$", seg, re.S)
    return (m.group(1), m.group(2)) if m else ("", seg)


def mask_proxy(proxy):
    """Mask embedded credentials in a proxy string before it reaches any
    log, toast or diagnostics line. Handles scheme URLs
    ('http://user:pass@corp:8080'), per-scheme entries ('socks=user:pass@h:p')
    and the IE ProxyServer list format ('u:p@h:8080;socks=proxy:1080') —
    per-segment and @-anchored (rpartition: a password containing '@',
    u:p@ss@h, used to leak its tail past the mask)."""
    def _seg(seg):
        prefix, rest = _split_prefix(seg)
        if "@" in rest:
            creds, _, host = rest.rpartition("@")
            if ":" in creds:
                rest = creds.split(":", 1)[0] + ":***@" + host
        return prefix + rest

    return ";".join(_seg(seg) for seg in str(proxy or "").split(";"))


# ---- Windows session end (logoff / shutdown / restart) -----------------
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
WM_POWERBROADCAST = 0x0218
PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012
WM_DESTROY = 0x0002
WM_TIMER = 0x0113        # THE message: wparam carries the timer id
WM_TIMER_PROBE = 0x0113   # legacy aliases kept for the old handlers
WM_TIMER_AWAKE = 0x0114   # WM_TIMER id used by the suspend guard

WM_QUIT_MSG = 0x0012  # WM_QUIT


class SessionEndWatcher:
    """Detect that the Windows SESSION is ending and fire a callback.

    Why this exists: HookIP is a WINDOWED process (no console — console
    CTRL handlers never fire) and WM_QUERYENDSESSION/WM_ENDSESSION are
    sent as BROADCASTS to top-level windows, not as WM_PROTOCOLS atoms —
    so a Tk `root.protocol("WM_DELETE_WINDOW", …)`-style binding can
    never see them. Without this watcher, closing the lid / signing out
    / shutting down while the proxy is engaged terminates BOTH HookIP
    processes (app + watchdog) with no restore: after the reboot the
    registry still points every app at 127.0.0.1:<port> where nothing
    listens — the machine has no internet until HookIP happens to run
    again. (The RunOnce restore set at Start is the last-resort belt; a
    clean in-session restore is strictly better.)

    A hidden TOP-LEVEL window on its own thread receives the broadcasts
    (message-only HWND_MESSAGE windows do NOT — that was the first
    attempt and it silently saw nothing). The callback runs on the
    watcher thread; marshal to your UI thread yourself.
    """

    def __init__(self, on_session_end, on_suspend=None, on_resume=None,
                 on_wake=None):
        self._on_end = on_session_end
        # Lid close / sleep: Windows sends PBT_APMSUSPEND, NOT a session-end
        # broadcast. A proxy left engaged while the laptop sleeps points at
        # a frozen/dead local listener on resume. The app restores internet
        # before suspend and leaves itself stopped; Start is one click after
        # resume.
        self._on_suspend = on_suspend
        self._on_resume = on_resume
        # FALLBACK WAKE PROBE: PBT_APMRESUMEAUTOMATIC is not guaranteed on
        # every machine (hybrid standby, Modern Standby, some drivers). The
        # watcher timer below notices the wall-clock gap and reports it.
        self._on_wake = on_wake
        self._thread = None
        self._wndproc_ref = None   # keep the WNDPROC callback object alive
        self._hwnd = 0
        self._class_name = ""
        self._tid = 0
        self._fired = False
        self._suspend_fired = False
        self._suspend_at = 0.0
        self._last_tick = 0.0
        # idle guard state: None = never armed (a sleep can never be
        # inferred yet), float = the stamp of the short-awake window
        self._idle_lock = threading.Lock()
        self._idle_last = 0.0     # previous idle-clock sample (s)
        self._idle_at = 0.0       # ...and when it was taken
        self._idle_last_gap = 0.0  # the sleep that the suspend reports
        self._start_sighted = None     # how idle the user was at start()
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._armed = []          # timer ids the message loop really set
        self._start_calls = 0     # WNDPROC entries (diagnostic only)
    # -- internals (run on the watcher thread) ---------------------------
    def _proc(self, armed=None):
        """Message loop of the watcher thread.

        `armed` carries the timer ids over from start(), so the log can
        say WHICH probes are standing guard. `self._start_calls` counts
        every WNDPROC entry (diagnostic only)."""
        import ctypes
        import ctypes.wintypes as wt
        armed = armed if armed is not None else []
        self._armed = armed      # so the log can report what is armed
        # BASELINE FIRST, BEFORE ANY TIMER TICKS: a probe that starts one
        # tick behind would credit a machine that has been up for days
        # with a huge gap-pause and report a suspend nobody saw happen
        self._last_tick = time.time()
        user32 = ctypes.windll.user32
        # 64-bit correctness: without an explicit restype ctypes returns
        # c_int (32-bit) — the returned HMODULE/HWND would be TRUNCATED,
        # and a window whose low 32 bits are zero would read as failure
        _k32.GetModuleHandleW.restype = wt.HMODULE   # kernel32, not user32
        user32.CreateWindowExW.argtypes = [
            wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID]
        user32.CreateWindowExW.restype = wt.HWND
        # wparam/lparam are pointer-sized: without argtypes ctypes would
        # pass them as 32-bit c_int and an lparam over 2^31 overflows
        user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM,
                                          wt.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t   # LRESULT
        user32.UnregisterClassW.argtypes = [wt.LPCWSTR, wt.HINSTANCE]
        user32.UnregisterClassW.restype = wt.BOOL

        WNDPROC = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

        def wnd_proc(hwnd, msg, wparam, lparam):
            self._start_calls += 1
            if msg == WM_QUERYENDSESSION:
                # QUERY can be VETOED or the user can cancel shutdown. Only
                # returning TRUE here allowed a cancelled shutdown to close
                # HookIP (false positive). ENDSESSION tells us it is final.
                return 1
            if msg == WM_ENDSESSION:
                if wparam and not self._fired:
                    self._fired = True
                    try:
                        self._on_end()
                    except Exception:
                        pass
            elif msg == WM_TIMER:
                # THE LID SIGNAL, on the only WM_TIMER id this window
                # delivers (measured: a window's timer fires for its FIRST
                # id only). One clock, both edges - see _probe_idle.
                try:
                    self._probe_idle()
                except Exception:      # noqa: BLE001 - timer safety
                    pass
                return 0
            elif msg == WM_POWERBROADCAST:
                if wparam == PBT_APMSUSPEND and not self._suspend_fired:
                    self._suspend_fired = True
                    self._suspend_at = time.time()
                    with self._idle_lock:
                        # the broadcast is the truth: let the idle clock
                        # rebaseline from it instead of reporting a second
                        # wake for the same sleep
                        self._idle_last = 0.0
                    try:
                        if self._on_suspend:
                            self._on_suspend()
                    except Exception:
                        pass
                elif wparam in (PBT_APMRESUMESUSPEND,
                                PBT_APMRESUMEAUTOMATIC):
                    # re-arm for the NEXT lid close; the app stays stopped
                    # until the user presses Start.
                    self._suspend_fired = False
                    try:
                        if self._on_resume:
                            self._on_resume()
                    except Exception:
                        pass
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)
        # ctypes callback objects are freed when unreferenced — a GC'd
        # WNDPROC inside a live message loop is a hard crash
        self._wndproc_ref = WNDPROC(wnd_proc)

        # THE CLASS NAME MUST BE UNIQUE PER WATCHER. A window class is
        # registered ONCE PER PROCESS, so a fixed name made the SECOND
        # watcher's RegisterClassW fail with ERROR_CLASS_ALREADY_EXISTS
        # (measured: 1410) and start() returned False without a word -
        # "Session-end watcher unavailable" on every launch after the
        # first one in the same process, i.e. every restart, which is
        # exactly when a missed session-end leaves a dead proxy behind.
        class_name = "HookIPEndWatch-%d-%d" % (os.getpid(), id(self))
        self._class_name = class_name
        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", wt.UINT),
                        ("lpfnWndProc", WNDPROC),
                        ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int),
                        ("hInstance", wt.HINSTANCE),
                        ("hIcon", wt.HANDLE),
                        ("hCursor", wt.HANDLE),
                        ("hbrBackground", wt.HANDLE),
                        ("lpszMenuName", wt.LPCWSTR),
                        ("lpszClassName", wt.LPCWSTR)]
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.lpszClassName = class_name
        hinst = _k32.GetModuleHandleW(None)
        wc.hInstance = hinst
        if not user32.RegisterClassW(ctypes.byref(wc)):
            # SAY WHY. A refused class registration used to end here in
            # silence, so the caller could only report "unavailable".
            self._start_error = ("RegisterClassW refused (Windows error "
                                 f"{ctypes.get_last_error()})")
            self._ready.set()
            return
        # WS_OVERLAPPED (no WS_VISIBLE): a real top-level window that
        # stays invisible but still receives the session-end broadcasts
        self._hwnd = user32.CreateWindowExW(
            0, class_name, "HookIP session watch", 0,   # WS_OVERLAPPED
            0, 0, 0, 0, None, None, hinst, None)
        if not self._hwnd:
            self._ready.set()
            return
        self._ready.set()
        # FALLBACK WAKE TIMER: SetTimer + WM_TIMER on this thread. It writes
        # one float per second; the broadcast below is still the primary
        # signal, this only covers the machines that never send it.
        self._last_tick = time.time()
        TIMER_ID = 0x51
        user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT,
                                    ctypes.c_void_p]
        user32.SetTimer.restype = ctypes.c_size_t
        user32.KillTimer.argtypes = [wt.HWND, ctypes.c_size_t]
        user32.KillTimer.restype = wt.BOOL
        armed.append(TIMER_ID)
        user32.SetTimer(self._hwnd, TIMER_ID, self._PROBE_MS, None)
        # A SECOND TIMER NEEDS A SECOND WINDOW: measured on this machine, a
        # window's only WM_TIMER id that ever fires is the FIRST one
        # registered - a SetTimer call that succeeds (and periodic that
        # re-arm over it) is simply never delivered for any other id, and
        # the stray WM_TIMERs arrive at the first handler. So the mains
        # probe gets its own window/thread, where it, too, is the first.
        # ONE TIMER, AND ONLY ONE: measured, a window delivers WM_TIMER
        # for its FIRST timer id only (a second SetTimer succeeds and is
        # never delivered). The idle clock - the only sleep signal that
        # needs no power API and touches no input state - rides this tick.
        msg = wt.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            user32.KillTimer(self._hwnd, TIMER_ID)

        user32.DestroyWindow(self._hwnd)
        user32.UnregisterClassW(class_name, hinst)

    # -- idle guard --------------------------------------------------------
    _IDLE_START_MAX = 600.0   # an idle clock beyond this at Start = no user

    @staticmethod
    def _input_idle_s():
        """The UserIdle clock in seconds, or None when unreadable.

        The ONLY sleep signal every Windows version shares: it is reset by
        real input and never by a power transition. During a suspend its
        reference tick keeps counting (measured: 61 s after a 61 s sleep),
        so it also reports how long the SLEEP lasted, not the user's pause.
        """
        try:
            import ctypes

            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [("cbSize", ctypes.c_uint),
                            ("dwTime", ctypes.c_uint)]

            lii = LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
            if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
                return None
            idle = (ctypes.windll.kernel32.GetTickCount()
                    - lii.dwTime) / 1000.0
            return idle + 2 ** 32 if idle < 0 else idle
        except Exception:                  # noqa: BLE001 - guard only
            return None

    def _idle_allowed(self):
        """True when the guard is meaningful for this session.

        A session the user has not touched for ten minutes must not be
        watched as if someone were sitting at the console."""
        sighted = self._start_sighted
        return sighted is None or sighted <= self._IDLE_START_MAX

    def sight(self):
        """The user just acted: they are at the machine. Mark the session used."""
        try:
            self._start_sighted = self._input_idle_s()
        except Exception:          # noqa: BLE001 - guard only
            return False
        return self._idle_allowed()

    # -- the idle clock decides (no keep-awake, no ES guesswork) ----------

    _IDLE_GAP_S = 30.0        # > this much input-idle = the machine slept

    def _idle_verdict(self, idle, now):
        """ONE verdict from ONE sample of the idle clock (caller holds lock).

        The clock RISING past the threshold is the only event that reports
        the suspend; its FALL (the next real gesture) is the resume. Both
        edges come from this one sample, so there is exactly one suspend
        and one resume per sleep - a real trace produced three of each
        inside two seconds while three probes each judged "resume" on the
        same long reading."""
        last, last_at = self._idle_last, self._idle_at
        self._idle_last, self._idle_at = idle, now
        # WITH A PREVIOUS SAMPLE the clock must have moved forward by real
        # time - EXCEPT its one fall (the user's gesture), which is the
        # resume. The FIRST sample after a resume can already be long (the
        # machine was asleep, nothing reset it): that is still a sleep.
        if last_at > 0.0 and last > idle and not (
                self._suspend_fired and last >= self._IDLE_GAP_S):
            return None                    # the clock cannot rewind by itself
        crossed = last_at <= 0.0 or last < self._IDLE_GAP_S <= idle
        if idle >= self._IDLE_GAP_S and crossed:
            if self._suspend_fired:
                return None                # reported this sleep already
            return "suspend", idle
        # THE FALL IS ONE SAMPLE WIDE: 41 -> 44 is still the same sleep,
        # but the first reading under the threshold is the user's gesture
        # and must report now - not one tick later (measured: three probes
        # polling after a resume reported three resumes).
        if idle < self._IDLE_GAP_S and self._suspend_fired \
                and last >= self._IDLE_GAP_S:
            return "resume", self._idle_last_gap
        return None                        # a used machine: nothing to say

    def _probe_idle(self):
        """Measure the idle clock - and NOTHING else.

        THE BUG THIS REPLACES. The user's report: "when im away not just
        shutdown and SLEEP while machine is running ... when im return and
        saw games disconnect". The old version called the app's suspend
        handler as soon as input idleness passed _IDLE_GAP_S (30 s), and
        that handler runs stop_proxy(). So "the user stopped moving the
        mouse for half a minute" - a machine that is ON, with a game
        running - switched HookIP off and dropped every open connection.
        The docstring admitted the two cases "look identical" and reported
        both anyway; a guess must never switch off the user's protection.

        Idle input is not evidence of sleep: a parked game, a render, a
        video, a laptop across the room and a machine in S3 all show the
        same idle counter. Only Windows can say which happened, and it does:
        PBT_APMSUSPEND on this window (the authoritative path), or the
        sleep-time counter in sleep_seconds(). This probe keeps the
        readings the resume line and Diagnostics use, and reports nothing.
        """
        try:
            idle = type(self)._input_idle_s()
            if idle is None:
                return
            with self._idle_lock:
                self._idle_at = time.time()
                self._idle_last = idle
        except Exception:                  # noqa: BLE001 - probe only
            return

    # -- fallback wake probe (watcher thread) ------------------------------
    _PROBE_MS = 1000          # 1 Hz timer: cheap, and fine-grained enough

    @staticmethod
    def sleep_seconds():
        """Total time this BOOT spent asleep, in seconds (0.0 if unknown).

        THE AUTHORITATIVE NUMBER. GetTickCount64 keeps counting while the
        machine is suspended; QueryUnbiasedInterruptTime explicitly does
        NOT. Their difference is exactly the time spent asleep since boot,
        so a CHANGE between two samples is a real suspend - unlike an idle
        counter or a late timer, which cannot tell a sleeping machine from
        a busy one (measured: a blocked thread and a suspended machine both
        show the same gap in both clocks, ratio 1.0000).

        Returns 0.0 when the API is unavailable: a caller must treat 0.0 as
        "no evidence", never as "not asleep"."""
        try:
            _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            _k32.GetTickCount64.restype = ctypes.c_ulonglong
            _k32.QueryUnbiasedInterruptTime.restype = ctypes.c_int
            _k32.QueryUnbiasedInterruptTime.argtypes = [
                ctypes.POINTER(ctypes.c_ulonglong)]
            ub = ctypes.c_ulonglong()
            if not _k32.QueryUnbiasedInterruptTime(ctypes.byref(ub)):
                return 0.0
            awake_ms = ub.value / 10000.0          # 100-ns units
            up_ms = float(_k32.GetTickCount64())
            asleep = (up_ms - awake_ms) / 1000.0
            # a negative or absurd value means the counters disagree (a
            # wrapped clock, a VM quirk): report "no evidence"
            if asleep < 0.0 or asleep > 400 * 24 * 3600.0:
                return 0.0
            return asleep
        except Exception:                  # noqa: BLE001 - evidence only
            return 0.0

    # -- API (any thread) -------------------------------------------------
    def start(self):
        """Start watching; True when the watcher window/thread is ready."""
        try:
            with self._lock:
                self._fired = False
                self._suspend_fired = False
                self._ready.clear()
                self._hwnd = 0
                self._start_calls = 0
            # TAKE THE BASELINE NOW. _idle_allowed() compares "how idle the
            # user was when this watcher started" against a ten-minute
            # ceiling, but NOTHING ever set that baseline (sight() had no
            # caller), so it read None - which the comparison treats as
            # "a live user". Record it, and note whether the session was
            # BORN already idle: such a session must not judge its first
            # reading as a sleep (see _probe_idle). Idle is judged on the
            # same ceiling as _idle_allowed, so a machine left alone for
            # longer than that stays unwatched, exactly as before.
            # _input_idle_s is a STATICMETHOD: calling it through `self`
            # would pass an extra argument (that TypeError is swallowed by
            # this try/except and start() would return False silently).
            _seed = type(self)._input_idle_s()
            self._start_sighted = _seed
            try:
                self._born_idle = bool(
                    _seed is not None
                    and self._IDLE_GAP_S <= _seed <= self._IDLE_START_MAX)
                with self._idle_lock:
                    self._idle_last = _seed if _seed is not None else 0.0
                    self._idle_at = time.time()
                    self._idle_last_gap = 0.0
            except Exception:              # noqa: BLE001 - guard only
                self._born_idle = False
            self._armed = []
            self._thread = threading.Thread(target=self._proc,
                                           args=(self._armed,),
                                           daemon=True,
                                           name="hookip-endwatch")
            self._thread.start()
            # Wait for a REAL result, not a fixed 3 s when the class/window
            # creation fails immediately (that was a 3 s startup stall).
            self._ready.wait(3.0)
            self._tid = self._thread.ident or 0
            return bool(self._hwnd) and self._thread.is_alive()
        except Exception:
            self._thread = None
            return False

    def armed(self):
        """True while the watcher window exists and its thread runs —
        the honest answer for diagnostics ('Shutdown safety' row): a
        started-but-windowless watcher is a lie, and a stopped one must
        not be reported as protection."""
        t = self._thread
        return bool(self._hwnd) and bool(t and t.is_alive())

    def stop(self):
        """End the watcher (the message loop breaks on WM_QUIT).

        THE WINDOW AND ITS CLASS ARE HANDLES TOO. The loop used to exit on
        WM_QUIT before the cleanup lines ran, so DestroyWindow and
        UnregisterClassW were skipped on every stop: the hidden window and
        its class stayed alive until the process ended (a restart - every
        second start in the same process - then failed RegisterClassW with
        ERROR_CLASS_ALREADY_EXISTS and reported "Session-end watcher
        unavailable"). stop() now waits for the thread, then destroys the
        window and frees the class itself if the thread is really gone."""
        t, tid = self._thread, self._tid
        self._thread = None
        if t and t.is_alive() and tid:
            try:
                import ctypes
                ctypes.windll.user32.PostThreadMessageW(tid, WM_QUIT_MSG, 0, 0)
                t.join(timeout=2.0)
            except Exception:
                pass
        alive = bool(t and t.is_alive())
        if alive:
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd, self._hwnd = self._hwnd, 0
            if hwnd:
                user32.DestroyWindow(hwnd)
            cls, self._class_name = self._class_name, ""
            if cls:
                user32.UnregisterClassW(cls, _k32.GetModuleHandleW(None))
        except Exception:      # noqa: BLE001 - exit path
            pass


def strip_creds(proxy):
    """Remove credentials entirely (restore.cmd must not carry a masked —
    i.e. BROKEN — password: 'user:***@h' would literally become the new
    ProxyServer after a crash restore). The host:port survives; auth
    re-prompts. The real values live only in the encrypted backup."""
    def _seg(seg):
        prefix, rest = _split_prefix(seg)
        if "@" in rest:
            rest = rest.rpartition("@")[2]
        return prefix + rest

    return ";".join(_seg(seg) for seg in str(proxy or "").split(";"))


def compare(before, after, pac_token=""):
    """What the restore actually CHANGED, field by field.

    Users reporting a bug could not say what HookIP did to their machine:
    the log only said "restored to previous settings". This turns the
    before/after registry snapshot into the exact diff, with the PAC
    token masked (the text is meant to be pasted into a report).

    Returns (changed_lines, unchanged_fields): `changed_lines` are
    "Field: old -> new" strings; `unchanged_fields` names what stayed the
    same, so a reader can tell a real change from a re-write.
    """
    def _mask(v):
        if v is None or v == "":
            return "(not set)"
        s = str(v)
        if pac_token:
            s = s.replace(pac_token, "***")
        return mask_proxy(s) if len(s) > 120 else s

    changed = []
    unchanged = []
    for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL",
                 "ProxyOverride"):
        old = before.get(name) if isinstance(before, dict) else None
        new = after.get(name) if isinstance(after, dict) else None
        # normalize the enable flag: 0/None/"": all mean off
        if name == "ProxyEnable":
            old = 1 if old else 0
            new = 1 if new else 0
        else:
            old = "" if old in (None, "") else str(old)
            new = "" if new in (None, "") else str(new)
        if old == new:
            unchanged.append(name)
        else:
            changed.append(f"{name}: {_mask(old)} -> {_mask(new)}")
    return changed, unchanged


def describe(vals, pac_token=""):
    """Human-readable proxy summary for logs and the Diagnostics report.

    pac_token is masked out of the PAC URL: the report is designed to be
    copy-pasted into bug reports, and the token lets anyone POST a PAC
    request that looks like this install's."""
    if not vals or not vals.get("ProxyEnable") and not vals.get("AutoConfigURL"):
        return "direct connection (no proxy)"
    parts = []
    if vals.get("ProxyEnable"):
        parts.append(f"manual proxy {mask_proxy(vals.get('ProxyServer'))}")
    if vals.get("AutoConfigURL"):
        acu = str(vals["AutoConfigURL"])
        if pac_token:
            acu = acu.replace(pac_token, "***")
        parts.append(f"PAC {acu}")
    if vals.get("ProxyOverride"):
        parts.append("bypass: " + vals["ProxyOverride"])
    return "; ".join(parts) if parts else "direct"


# ----------------------------------------------------------------------
class BackupError(OSError):
    """The encrypted proxy backup could not be written (DPAPI failure,
    disk error). Raised by backup() so apply_manual/apply_pac/apply_both
    abort BEFORE any registry write — without a backup, Stop's fallback
    remove_proxy() would erase the user's original (possibly corporate)
    proxy configuration with no way back."""


def backup(port=None, token="", fresh=True):
    """Snapshot the CURRENT system proxy into the encrypted backup.

    port/token identify the HookIP session this backup belongs to (stored
    inside the encrypted JSON under "_hookip"; legacy backups without it
    keep working). Raises BackupError when the backup itself cannot be
    written — callers (apply_*) must abort with nothing changed. It still
    succeeds SILENTLY when it deliberately skips: the registry already
    holds this very session's state (an exact _is_ours match), so there
    is nothing new to save.

    fresh=True (a Start applying the proxy for this session): the current
    registry IS the user's original — snapshot it, even over an older
    backup (the user may have changed their proxy settings since the
    last session).
    fresh=False (a MID-SESSION re-apply: drift repair, restricted-mode
    flip, one-click exclusion): the registry may hold a mid-session
    EXTERNAL state — a policy tool or VPN client that wiped/changed the
    proxy while HookIP runs. That state is NOT the user's original, and
    overwriting the backup with it destroyed the only copy of the real
    original (Stop then 'restored' the wiped state — the corporate
    proxy config was lost). The stored snapshot wins; only a fresh
    Start re-snapshots."""
    # remember the port so a stale pointer at it is recognized as OUR
    # leftover by the cleanup paths (see note_own_port)
    note_own_port(port)
    cur = read_current()
    if not cur:
        # read_current() returns {} when the key could not be opened (and
        # always returns all four names when it could). Snapshotting an
        # unreadable registry as "all values absent" made restore DELETE the
        # user's original values; only a genuinely missing key means absent.
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY_PATH, 0,
                                winreg.KEY_READ):
                pass
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise BackupError(
                "could not read the current proxy settings before backing "
                f"them up: {exc}") from exc
    # Never overwrite the saved original with HookIP's own proxy state —
    # that would happen if a second instance (or a restart) backed up while
    # the first instance's proxy was already active. EXACT match on this
    # session's port/token: the old heuristic also swallowed a local
    # Clash/Fiddler on 127.0.0.1:<other port>.
    if has_backup():
        if _is_ours(cur, port, token):
            return
        if is_stale_hookip(cur, port, token):
            # the registry still points at a PREVIOUS HookIP session (crash
            # with Remember off, or a stale PAC URL). Snapshotting THAT as
            # the 'original' would replace the user's real corporate/direct
            # settings with HookIP's own dead entry.
            return
        if not fresh:
            return             # mid-session external state — keep the original
    os.makedirs(os.path.dirname(backup_path()) or ".", exist_ok=True)
    # ENCRYPTED at rest (HKCFG1): the backup holds the user's ORIGINAL
    # system-proxy config — corporate ProxyServer strings can embed
    # credentials (user:pass@proxy:8080) and ProxyOverride lists internal
    # hostnames. In plaintext this file was the single most profile-able
    # object HookIP wrote.
    from . import dataguard
    # atomic write: a crash mid-write must not leave a truncated HKCFG1:
    # file that restore_from_file would (correctly) refuse — losing the
    # backup means losing the user's original proxy config
    tmp = None
    try:
        payload = dict(cur)
        # RECORD ABSENCE EXPLICITLY: restore used to delete every key the
        # payload did not carry, so a disabled proxy that still stores its
        # ProxyServer lost that value on restore. Only a snapshot that
        # names the key as absent may delete it.
        for _k in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
            if payload.get(_k) is None:
                payload[_k] = _ABSENT
        payload["_hookip"] = {"port": port, "token": token}
        connblob = _read_conn_blob()
        if connblob:
            # the ORIGINAL Connections blob: the apply side clears the
            # WPAD auto-detect flag, so the restore paths (including the
            # plaintext recovery script) need the verbatim original
            payload[_CONN_BLOB_KEY] = connblob.hex()
        connflags = _conn_flags()
        if connflags is not None:
            # the AUTHORITATIVE original flag state, restored through the
            # WinINET API (atomic with WinINET's memory — no stale flush)
            payload[_CONN_FLAGS_KEY] = connflags
        blob = dataguard.encrypt_bytes(json.dumps(payload).encode("utf-8"))
        # ONE place: the file Stop, the watchdog and restore.cmd look for
        tmp = backup_path() + f".{os.getpid()}.{threading.get_ident()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, backup_path())
    except OSError as exc:
        try:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        # NOT silent: apply_* must not overwrite the proxy settings with
        # no backup on disk
        raise BackupError(f"could not write the proxy backup: {exc}") from exc
    # the belt gets the SAME absence-marked payload: an unset key must be
    # cleared explicitly, a stored one restored verbatim
    _write_restore_cmd(payload, port=port)


def _parse_backup_text(raw):
    """Backup text -> dict or None (HKCFG1-encrypted or legacy plaintext).
    Shared by restore_from_file / backup_meta / the watchdog child."""
    if not isinstance(raw, str):
        return None
    vals = None
    if raw.startswith("HKCFG1:"):
        from . import dataguard
        plain = dataguard.decrypt_bytes(raw)
        if plain is not None:
            try:
                vals = json.loads(plain.decode("utf-8"))
            except ValueError:
                vals = None
    else:
        try:
            vals = json.loads(raw)   # legacy plaintext backup
        except ValueError:
            # LEGACY 'KEY=VALUE' BACKUP (the SNIper-era format the data
            # sweep still names). It was never parsed, so every consumer
            # saw "no backup": the network's own ProxyOverride silently
            # vanished from the CLI NO_PROXY, and restore_* treated a dead
            # HookIP pointer as foreign. Only the four proxy keys are read.
            vals = {}
            for line in raw.splitlines():
                one = line.strip().split("=", 1)
                if len(one) != 2 or one[0].lower() not in (
                        "proxyenable", "proxyserver", "proxyoverride",
                        "autoconfigurl"):
                    continue
                k = ("ProxyEnable" if one[0].lower() == "proxyenable"
                     else "ProxyServer" if one[0].lower() == "proxyserver"
                     else "ProxyOverride" if one[0].lower() == "proxyoverride"
                     else "AutoConfigURL")
                v = one[1].strip()
                if k == "ProxyEnable":
                    vals[k] = 1 if v not in ("", "0") else 0
                else:
                    vals[k] = v or None
            vals = vals or None
    return vals if isinstance(vals, dict) else None


def backup_meta():
    """(port, token) of the session that WROTE the current backup, or
    (None, ""). Decrypts the backup; never raises."""
    try:
        with open(backup_path(), "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return (None, "")
    vals = _parse_backup_text(raw)
    meta = vals.get("_hookip") if isinstance(vals, dict) else None
    if isinstance(meta, dict):
        port = meta.get("port")
        token = meta.get("token")
        if isinstance(port, int) and not isinstance(port, bool) and \
                1 <= port <= 65535:
            return (port, str(token or ""))
    return (None, "")


def is_hookip_leftover(vals, port=None, token=""):
    """True when a DISARMED registry state still carries a HookIP pointer.

    ProxyEnable=0 with HookIP's own ProxyServer (or its own PAC URL):
    Windows uses a direct connection, so is_dead_hookip_entry() answers
    False (a disabled entry is not in use) and _is_ours() answers False
    for a manual entry (a live bypass must be repaired). Both saying "not
    ours" made 'Restore internet' hit the FALSE-POSITIVE GUARD, DISCARD
    the backup and leave HookIP's address in the key - the user's original
    proxy/PAC was lost and the stale server kept breaking .NET clients
    that read ProxyServer regardless of the switch.

    Only a provably-HookIP value matches: the exact loopback address for
    `port` (`port=None` = the default/fallback/remembered ports), or a
    loopback PAC in HookIP's own URL shape. A stored foreign server, a
    foreign PAC or a disabled local Clash/Fiddler proxy stays False.
    Never raises."""
    try:
        v = vals or {}
        if not isinstance(v, dict) or v.get("ProxyEnable"):
            return False
        ps = str(v.get("ProxyServer") or "").strip()
        ac = str(v.get("AutoConfigURL") or "").strip()
        if ac:
            if pac_url_is_ours(ac, port, token):
                return True
            return bool(_hookip_pac_port(ac)[1])
        if not ps:
            return False
        if port and ps == f"127.0.0.1:{port}":
            return True
        return looks_like_hookip_pointer(ps, port)
    except Exception:      # noqa: BLE001 - uncertainty must not claim ours
        return False


def is_stale_hookip(vals, port, token):
    """Does this registry state belong to HOOKIP — the current session OR
    the session that wrote the backup?

    After a crash with 'Remember settings' off, the new session's
    port/PAC token differ from the crashed one, so an exact
    _is_ours(cur, port, token) missed the stale entry — and the caller
    then discarded the only backup. Matching EITHER session fixes that;
    an unrelated third-party proxy still returns False.

    A DISARMED HookIP leftover (ProxyEnable=0, HookIP's ProxyServer still
    in the key) counts too: see is_hookip_leftover."""
    mp, mt = backup_meta()
    note_own_port(mp)        # the session that wrote the backup owned it
    # backup_meta() returns (None, "") when the backup is missing or
    # legacy — passing port=None into _is_ours would fall through to the
    # 127.0.0.1 HEURISTIC and mistake a local Clash/Fiddler/V2Ray proxy
    # for HookIP's own stale entry, letting 'Restore internet' wipe it.
    # Only run the backup-session check with a real port.
    return (_is_ours(vals, port, token)
            or (mp is not None and _is_ours(vals, mp, mt))
            or is_hookip_leftover(vals, port, token)
            or (mp is not None and is_hookip_leftover(vals, mp, mt))
            or is_hookip_leftover(vals))


# The PAC URL HookIP actually writes: http://127.0.0.1:<port>/<token>.pac
# where <token> is secrets.token_hex(8) — 16 lowercase hex characters.
# Notes and tests also used the self-identifying 'hookip-<name>.pac' form;
# both are accepted, and only on a loopback host.
_HOOKIP_PAC_RE = re.compile(
    r"^https?://(\[[0-9a-fA-F:]+\]|[^/?#:]+)(?::(\d+))?/([^/?#]+)\.pac$",
    re.IGNORECASE)
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")


def _hookip_pac_port(ac):
    """(port_text, ok) when `ac` has the SHAPE of HookIP's own PAC URL:
    a loopback http URL ending '/<name>.pac' whose name is either the
    16-hex PAC token apply_pac()/apply_both() really write, or the legacy
    'hookip-<name>' form.

    WHY A SHAPE TEST INSTEAD OF '/hookip-': apply_pac() writes
    'http://127.0.0.1:<port>/<token>.pac' — no 'hookip-' text in it —
    while the last-resort ownership checks only accepted '/hookip-'. A
    crashed session's stale PAC URL (backup gone, or a different
    port/token) therefore matched NEITHER the exact session match NOR
    this shape: Stop, Uninstall and startup recovery left Windows
    pointing at a dead local PAC URL (every browser: no internet). Other
    tools' local PAC URLs ('/proxy.pac', '/wpad.dat') do not match and
    stay foreign. Never raises."""
    try:
        m = _HOOKIP_PAC_RE.match(str(ac or "").strip())
        if not m:
            return ("", False)
        host = m.group(1).strip("[]").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            return ("", False)
        name = m.group(3)
        if not (name.lower().startswith("hookip-")
                or _HEX16_RE.match(name)):
            return ("", False)
        return (m.group(2) or "80", True)
    except Exception:      # noqa: BLE001 — never raise into a restore
        return ("", False)


def looks_like_ours(vals):
    """Last-resort HookIP identification WITHOUT session context.

    The PAC URL HookIP writes is
    http://127.0.0.1:<port>/<token>.pac with a 16-hex token
    (secrets.token_hex(8)); the legacy self-identifying
    '/hookip-<name>.pac' form is accepted too, and only on a loopback
    host. Used ONLY after the exact session match fails: a crashed
    session's stale PAC entry (different port/token, backup already gone)
    used to fall through to 'nothing to restore' while the internet was
    still broken — the old '/hookip-' test matched a marker the app never
    wrote."""
    ac = str((vals or {}).get("AutoConfigURL") or "")
    return _hookip_pac_port(ac)[1]


def has_backup():
    return os.path.isfile(backup_path())


def discard_backup(path=None):
    """Delete a stale proxy backup WITHOUT applying it.

    False-positive guard: a backup exists whenever a session did not end
    cleanly — but the user (or another tool) may have already fixed the
    system proxy manually. Restoring the stale backup over their manual
    config would silently CLOBBER it. When the registry no longer points
    at HookIP, the right move is to drop the backup."""
    # default bound at CALL time: a def-time default would freeze the
    # module constant forever (tests redirect BACKUP_PATH; the same
    # frozen-default pattern in restore_from_file is kept for API
    # stability — there it is equivalent in production)
    if path is None:
        path = backup_path()
    try:
        os.remove(path)
        return True
    except OSError:
        return False


# restore.cmd line grammar (see _write_restore_cmd):
#   reg add "HKCU\<KEY_PATH>" /v <Name> /t REG_<TYPE> /d "<value>" /f
#   reg delete "HKCU\<KEY_PATH>" /v <Name> /f
#   reg add "HKCU\<CONN_KEY>"  /v DefaultConnectionSettings /t REG_BINARY /d "<hex>" /f
_ADD_RE = re.compile(
    r'reg\s+add\s+"HKCU\\(?P<key>[^"]+)"\s+/v\s+(?P<name>\w+)\s+'
    r'/t\s+REG_(?P<typ>[A-Z]+)\s+/d\s+(?:"(?P<val>[^"]*)"|(?P<val2>\S+))\s+/f',
    re.IGNORECASE)
_DEL_RE = re.compile(
    r'reg\s+delete\s+"HKCU\\(?P<key>[^"]+)"\s+/v\s+(?P<name>\w+)\s+/f',
    re.IGNORECASE)


def restore_from_cmd(path=None):
    """Recover the original proxy settings from the PLAINTEXT restore.cmd
    script that backup() writes alongside every encrypted backup.

    Fallback for the case the ENCRYPTED backup cannot be decrypted (a
    degraded DPAPI session used to make 'Restore internet' fail with no
    second chance). The script's values have credentials STRIPPED (it is
    plaintext on disk by nature) — a user with an authenticated upstream
    must re-enter the password afterwards; that is stated in the log.
    Returns True when the registry was written; never raises."""
    if path is None:
        path = restore_cmd_path()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return False
    # None = UNKNOWN (the script held no line for it): _write leaves such
    # a key alone. Only an explicit "reg delete" line clears a value - and
    # it must map to _ABSENT: None means "leave alone" in _write, so the
    # old mapping left HookIP's own ProxyServer/AutoConfigURL in place
    # after a recovery-script restore of a direct original.
    vals = {"ProxyEnable": 0, "ProxyServer": None,
            "ProxyOverride": None, "AutoConfigURL": None}
    # v2 scripts percent-escape values for cmd.exe. They are identical
    # except for the marker; a LEGACY script (no marker) carries the raw
    # value and must NOT be unescaped (a literal '%%' there is real).
    _v2 = "rem HookIP restore v2" in text
    parsed = False
    for m in _ADD_RE.finditer(text):
        if m.group("key").lower() == CONN_KEY.lower() and \
                m.group("name") == CONN_BLOB_NAME:
            # the original Connections blob (WPAD flag included)
            vals[_CONN_BLOB_KEY] = (m.group("val") or "")
            parsed = True
            continue
        if m.group("key").lower() != KEY_PATH.lower():
            continue
        name = m.group("name")
        if name not in vals:
            continue
        raw = m.group("val") if m.group("val") is not None else m.group("val2")
        if name == "ProxyEnable":
            vals[name] = 1 if raw.strip() in ("1", "0x1") else 0
        else:
            if _v2 and raw:
                raw = raw.replace("%%", "%")
            # "" is a VALUE (the script writes `/d ""` for an empty
            # original): `raw or None` turned it into "leave alone" and
            # kept whatever HookIP had written there.
            vals[name] = raw
        parsed = True
    for m in _DEL_RE.finditer(text):
        if m.group("key").lower() != KEY_PATH.lower():
            continue
        name = m.group("name")
        if name in vals:
            vals[name] = _ABSENT
            parsed = True
    if not parsed:
        return False
    try:
        _write(vals)
    except OSError:
        return False
    return True


def restore_from_file(path=None):
    if path is None:
        path = backup_path()  # bound at CALL time: a def-time default
                              # would freeze the module constant forever
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return False
    # current format: encrypted (HKCFG1). A legacy plaintext backup is
    # honored once (restore is best-effort and the file is removed
    # afterwards either way) — fail-closed on unreadable ours-format blobs
    vals = _parse_backup_text(raw)
    if not isinstance(vals, dict):
        return False
    _write(vals)
    try:
        os.remove(path)
    except OSError:
        pass
    return True


def _norm_override_pattern(p):
    """bypass-pattern normalization — the SAME form the browser sends and
    the tunnel side compares (proxy._norm_domain semantics, kept local to
    avoid a circular import):
      - trimmed/lowered, trailing dot AND a trailing :port stripped
        (a pasted 'https://host:8080/x' used to leave 'host:8080' —
        which never matched anything in WinINET, the PAC or the tunnel)
      - IDN labels in punycode (WinINET compares the punycode wire form;
        a Unicode pattern like 'bücher.de' used to never match)
      - [::1]:8080 bracket form -> ::1 (the built-in local rules cover it)
    """
    p = str(p).strip().lower()
    # '?' is only a query separator in a REAL URL — on a scheme-less
    # pattern it is a legitimate shExpMatch WILDCARD ('exam?le.com');
    # the old unconditional split('?') truncated it to 'exam'
    had_scheme = bool(re.match(r"^[a-z0-9+.-]+://", p))
    if had_scheme:
        p = re.sub(r"^[a-z0-9+.-]+://", "", p)   # pasted URL -> its host
    # .strip('.') covers BOTH a trailing dot (already stripped before) and
    # the '.example.com' idiom: a leading dot used to survive into the
    # ProxyOverride as a dead '.example.com' entry plus a malformed
    # '*..example.com' (the override never matched it — PAC/tunnel did)
    p = (p.split("?")[0] if had_scheme else p).split("/")[0] \
        .split("@")[-1].strip(".")
    if not p:
        return p
    if p.startswith("[") and "]" in p:
        p = p[1:].split("]")[0]
    elif p.count(":") == 1 and p.split(":", 1)[1].isdigit():
        p = p.split(":", 1)[0]
    if any(ord(c) > 127 for c in p):
        # the shared rule (dnsmsg.idna_name): per label, never raises, and
        # '*' labels pass through - it used to keep a MIXED UTF-8/punycode
        # name when the codec raised (silent 'pass').
        p = dnsmsg.idna_name(p)
    return p


def bypass_patterns(excluded, restricted=False):
    """Translate HookIP excluded patterns into WinINET ProxyOverride
    entries: bare dotted domains match both the domain and its subdomains;
    '*.example.com' ALSO emits the bare domain (the PAC and the tunnel
    side both match it — the ProxyOverride did not, so manual mode sent
    the bare domain through HookIP while PAC mode bypassed it).

    Patterns the served PAC refuses (control chars, quotes, backslash —
    they break the PAC script) are skipped here TOO: all three exclusion
    sides must agree on what is junk, and ';' has WinINET-specific
    danger — it IS the ProxyOverride separator, so a pattern containing it
    would silently inject extra bypass entries.

    restricted=True: DIRECT is blocked on this network, so NO extra bypass
    entries are produced at all — neither the built-in direct hosts nor the
    user's exclusions (the served PAC and the CLI NO_PROXY apply the same
    rule; passing the list here by mistake must not undo it)."""
    if restricted:
        return []
    parts = []
    seen = set()
    # Built-in DeepAI Code hosts go DIRECT on EVERY side (this is the
    # Windows ProxyOverride side; the PAC and tunnel use directlist too).
    # DeepAI's long-lived API/auth/download flows were interrupted when
    # fragmented through the local proxy. On a restricted network
    # (restricted=True) DIRECT is blocked: the early return above drops
    # BOTH these and the user's exclusions so nothing tries a blocked
    # direct connection while the tunnel chains through the required
    # upstream.
    _listed = directlist.patterns()
    for p in _listed + list(excluded or []):
        p = _norm_override_pattern(p)
        if not p or p.startswith("#") or "/" in p:
            continue
        # PAC-parity junk filter (proxy._serve_pac skips exactly these)
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in p) \
                or '"' in p or "'" in p or "\\" in p or ";" in p:
            continue
        if p in seen:
            continue        # 'example.com' and 'example.com:8080' normalize
        seen.add(p)         # to the same entry — keep the list unique
        if "?" in p:
            # ProxyOverride has NO '?' wildcard (only '*'): the entry
            # would be a dead literal that silently disagrees with the
            # tunnel/PAC (both match it as a glob). All-or-nothing rule,
            # same as NO_PROXY: unrepresentable -> skipped, and the
            # Start warn names it. Manual mode then gives those hosts an
            # extra hop through HookIP — never a different verdict.
            continue
        if p.startswith("*."):
            rest = p[2:]
            parts.append(p)
            # bare-domain parity ONLY for a clean remainder: stripping
            # the prefix off a wildcard remainder produced ANOTHER
            # PATTERN ('*.*.com' emitted '*.com' — every .com site went
            # DIRECT in manual mode, far wider than the user asked)
            if rest and "*" not in rest and "?" not in rest:
                parts.append(rest)
        elif "*" in p:
            # a GLOB pattern that is not a clean '*.domain' is ONE glob on
            # the PAC and tunnel sides (shExpMatch / _shexp_match). Adding
            # a synthetic '*.' form ('a*.com' -> '*.a*.com', 'example.*' ->
            # '*.example.*') bypassed hosts the user never excluded — the
            # same widening the '*. ' branch above stops for '*.*.com'.
            parts.append(p)
        elif "." in p and not p.replace(".", "").isdigit():
            parts.append(p)
            parts.append(f"*.{p}")
        else:
            parts.append(p)
    return parts


def _dedupe_override(override, extra):
    """Merge user bypass entries into the built-in list without duplicates
    (the default list already contains 'localhost' — the user's excluded
    list added it again, producing 'localhost;…;<local>;localhost')."""
    seen = []
    for part in override.split(";") + list(extra):
        p = part.strip().lower()
        if p and p not in seen:
            seen.append(p)
    return ";".join(seen)


def apply_manual(port, bypass=None, fresh=True, restricted=False):
    backup(port, fresh=fresh)
    override = LOCAL_PROXY_OVERRIDE
    extra = bypass_patterns(bypass, restricted=restricted)
    if extra:
        override = _dedupe_override(override, extra)
    vals = {
        "ProxyEnable": 1,
        "ProxyServer": f"127.0.0.1:{port}",
        "ProxyOverride": override,
        # A PAC script OUTRANKS the manual proxy in WinINET. A
        # pre-existing AutoConfigURL (a corporate PAC, or a stale HookIP
        # PAC from a crashed pac/both session) used to be left in place
        # because None means "leave alone" in _write: ProxyEnable and
        # ProxyServer looked perfect while Windows kept using that old
        # PAC — measured with WinHttpGetIEProxyConfigForCurrentUser (it
        # returned AutoConfigURL + our Proxy together, conn flags 0x7)
        # and the drift guard could never repair it (every re-apply left
        # it again). The backup snapshotted the original value (or the
        # absent marker), so delete the value here; every restore path
        # puts the user's own PAC back.
        "AutoConfigURL": _ABSENT,
    }
    _write(vals)
    # RETURN what was written: the drift check compares the
    # live registry against THIS snapshot (ProxyEnable/Override
    # tamper keeps _is_ours quiet — they are checked here too)
    return dict(vals)


def apply_pac(port, token, fresh=True):
    backup(port, token, fresh=fresh)
    vals = {
        "ProxyEnable": 0,
        "ProxyServer": None,
        "ProxyOverride": None,
        "AutoConfigURL": f"http://127.0.0.1:{port}/{token}.pac",
    }
    _write(vals)
    # RETURN what was written: the drift check compares the
    # live registry against THIS snapshot (ProxyEnable/Override
    # tamper keeps _is_ours quiet — they are checked here too)
    return dict(vals)


def apply_both(port, token, bypass=None, fresh=True, restricted=False):
    """Manual proxy AND PAC at once: every app that honours either
    mechanism now goes through HookIP. Both point at the same local
    listener, so there is no conflict — this simply widens coverage to
    apps that ignore one of the two settings."""
    backup(port, token, fresh=fresh)
    override = LOCAL_PROXY_OVERRIDE
    extra = bypass_patterns(bypass, restricted=restricted)
    if extra:
        override = _dedupe_override(override, extra)
    vals = {
        "ProxyEnable": 1,
        "ProxyServer": f"127.0.0.1:{port}",
        "ProxyOverride": override,
        "AutoConfigURL": f"http://127.0.0.1:{port}/{token}.pac",
    }
    _write(vals)
    # RETURN what was written: the drift check compares the
    # live registry against THIS snapshot (ProxyEnable/Override
    # tamper keeps _is_ours quiet — they are checked here too)
    return dict(vals)


LOCAL_PROXY_OVERRIDE = ("localhost;127.*;192.168.*;10.*;172.16.*;172.17.*;172.18.*;"
                        "172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;"
                        "172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;"
                        "172.31.*;<local>")


def _lan_address(addr):
    """True when *addr* points at a real LAN proxy (not HookIP itself)."""
    a = str(addr or "").lower()
    return bool(a) and "127.0.0.1" not in a and "localhost" not in a and "[::1]" not in a


def original_network_vals():
    """The user's pre-HookIP proxy snapshot (from the encrypted backup),
    shaped like read_current(): only the four proxy values, with the
    _ABSENT marker normalized to None. Never raises; returns {} when no
    readable backup exists.

    Why this exists: while HookIP runs, the per-user registry holds
    HookIP's OWN loopback proxy/PAC. Re-running network detection against
    read_current() therefore always saw HookIP's values, found no LAN
    proxy, and cleared the upstream — the network-change re-detection was
    effectively dead. The backup still holds the network's original
    configuration, so detection reads that instead."""
    try:
        with open(backup_path(), "r", encoding="utf-8") as fh:
            raw = fh.read()
        vals = _parse_backup_text(raw)
        if not isinstance(vals, dict):
            return {}
        out = {}
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                     "AutoConfigURL"):
            v = vals.get(name)
            if v == _ABSENT:
                v = None
            out[name] = v
        return out
    except Exception:      # noqa: BLE001 - detection must never raise
        return {}


def network_proxy_vals(port=None, token=""):
    """Values to run network-proxy detection against on a network change.

    - If the registry currently holds a FOREIGN setting (a VPN client or
      network tool wrote a new proxy while HookIP was running), that is
      the freshest evidence of the new network: use it.
    - Otherwise the registry holds HookIP's own loopback entry, so fall
      back to the original pre-HookIP snapshot in the backup.
    - An unreadable/empty registry read ({}) returns {} rather than
      guessing from an unrelated backup.

    Never raises."""
    try:
        cur = read_current()
    except Exception:      # noqa: BLE001
        cur = {}
    if not cur:
        return {}
    try:
        if _is_ours(cur, port, token) or is_stale_hookip(cur, port, token):
            return original_network_vals()
        return cur
    except Exception:      # noqa: BLE001
        return original_network_vals()


def _fetch_pac_text(acu, timeout=4):
    """Fetch a PAC script DIRECTLY (ProxyHandler({})), never through any
    environment/registry proxy. On a restricted network the PAC URL itself
    lives on the LAN and must be reachable without a proxy; routing the
    fetch through a stale env/system proxy could recurse or fail. Kept
    separate so tests can mock exactly this seam."""
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(acu, headers={"User-Agent": "HookIP"})
    with opener.open(req, timeout=timeout) as r:
        return r.read(65536).decode("latin1", "replace")


def _winhttp_autodetect_proxy():
    """Resolve a WPAD proxy through WinHTTP's auto-proxy API.

    Windows 10/11 stores 'Automatically detect settings' in the WinINET
    flags; WPAD is discovered over DHCP/DNS and is NOT visible in
    ProxyServer/AutoConfigURL. On a restricted network that uses WPAD as
    its only way out, HookIP used to clear the WPAD bit, find no upstream
    and fail every direct connect. WinHttpGetProxyForUrl with
    WINHTTP_AUTOPROXY_AUTO_DETECT performs the same WPAD lookup for a
    neutral HTTP URL and returns the winning proxy string. Best effort,
    never raises; callers run it off the UI thread (on worker detection).
    """
    try:
        class _AutoProxyOptions(ctypes.Structure):
            _fields_ = [("dwFlags", wt.DWORD),
                        ("dwAutoDetectFlags", wt.DWORD),
                        ("lpszAutoConfigUrl", wt.LPCWSTR),
                        ("lpvReserved", ctypes.c_void_p),
                        ("dwReserved", wt.DWORD),
                        ("fAutoLogonIfChallenged", wt.BOOL)]
        class _ProxyInfo(ctypes.Structure):
            _fields_ = [("dwAccessType", wt.DWORD),
                        ("lpszProxy", ctypes.c_void_p),
                        ("lpszProxyBypass", ctypes.c_void_p)]
        wh = ctypes.WinDLL("winhttp", use_last_error=True)
        wh.WinHttpOpen.argtypes = [wt.LPCWSTR, wt.DWORD, wt.LPCWSTR,
                                   wt.LPCWSTR, wt.DWORD]
        wh.WinHttpOpen.restype = ctypes.c_void_p
        wh.WinHttpGetProxyForUrl.argtypes = [
            ctypes.c_void_p, wt.LPCWSTR,
            ctypes.POINTER(_AutoProxyOptions), ctypes.POINTER(_ProxyInfo)]
        wh.WinHttpGetProxyForUrl.restype = wt.BOOL
        wh.WinHttpCloseHandle.argtypes = [ctypes.c_void_p]
        wh.WinHttpCloseHandle.restype = wt.BOOL
        try:
            wh.WinHttpSetTimeouts.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                              ctypes.c_int, ctypes.c_int,
                                              ctypes.c_int]
            wh.WinHttpSetTimeouts.restype = wt.BOOL
        except Exception:      # noqa: BLE001 - optional hardening
            pass
        h = wh.WinHttpOpen("HookIP", 1, None, None, 0)  # NO_PROXY session
        if not h:
            return ""
        try:
            try:
                wh.WinHttpSetTimeouts(h, 5000, 5000, 5000, 5000)
            except Exception:  # noqa: BLE001 - best effort
                pass
            opts = _AutoProxyOptions()
            opts.dwFlags = 0x1          # WINHTTP_AUTOPROXY_AUTO_DETECT
            opts.dwAutoDetectFlags = 0x3  # DHCP | DNS
            info = _ProxyInfo()
            # Neutral URL: we only want the network's WPAD proxy, not a
            # per-site PAC verdict (a PAC needs a JS engine HookIP lacks).
            if not wh.WinHttpGetProxyForUrl(
                    h, "http://www.msftconnecttest.com/connecttest.txt",
                    ctypes.byref(opts), ctypes.byref(info)):
                return ""
            try:
                if int(info.dwAccessType) != 3 or not info.lpszProxy:
                    return ""
                raw = (ctypes.wstring_at(info.lpszProxy) or "").strip()
                return _pick_wpad_proxy(raw)
            finally:
                try:
                    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    k32.GlobalFree.argtypes = [ctypes.c_void_p]
                    k32.GlobalFree.restype = ctypes.c_void_p
                    for ptr in (info.lpszProxy, info.lpszProxyBypass):
                        if ptr:
                            k32.GlobalFree(ctypes.c_void_p(ptr))
                except Exception:  # noqa: BLE001 — best effort
                    pass
        finally:
            try:
                wh.WinHttpCloseHandle(h)
            except Exception:  # noqa: BLE001 — best effort
                pass
    except Exception:  # noqa: BLE001 — detection is best-effort
        return ""


def _pick_wpad_proxy(value):
    """Pick the usable HTTP(S) proxy from a WinHTTP auto-proxy string.

    Accepts a bare 'host:port', a comma/semicolon/space-separated list,
    the Windows per-scheme 'http=host:port;https=host:port' form, and a
    PAC-style directive ('PROXY host:port', 'HTTPS host:port'). HTTPS is
    preferred when both schemes exist (HookIP's primary traffic is TLS;
    plain HTTP still goes to the same chosen upstream). DIRECT/PROXY/
    HTTPS/SOCKS* keywords are directives, never hostnames; Loopback, SOCKS
    and malformed values are rejected, matching the manual detector.
    """
    import re
    text = str(value or "").strip()
    if not text:
        return ""

    def _host_tokens(raw):
        out = []
        skip_next = False
        for tok in re.split(r"[;,\s]+", str(raw or "")):
            tok = tok.strip()
            if not tok:
                continue
            low = tok.lower()
            if low in ("direct", "proxy", "http", "https"):
                continue
            if low in ("socks", "socks4", "socks5", "socks4a", "socks5h"):
                skip_next = True
                continue
            if low.startswith(("socks=", "socks4=", "socks5=",
                               "socks4a=", "socks5h=")):
                continue
            if skip_next:
                skip_next = False
                continue
            out.append(tok)
        return out

    segs: list[str] = []
    if "=" in text:
        mapping: dict[str, str] = {}
        for part in text.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                k = k.strip().lower()
                if k in ("http", "https") and v.strip():
                    mapping[k] = v.strip()
        for k in ("https", "http"):
            if k in mapping:
                segs.extend(_host_tokens(mapping[k]))
        if not segs:
            for part in text.split(";"):
                if "=" not in part:
                    continue
                k, v = part.split("=", 1)
                if k.strip().lower().startswith("socks"):
                    continue
                segs.extend(_host_tokens(v))
    else:
        segs = _host_tokens(text)
    for seg in segs:
        cand = _clean_upstream(seg)
        if not cand:
            continue
        cand = cand.rstrip(",;")
        if ":" not in cand:
            cand += ":80"       # WinHTTP/PAC no-port default
        if _lan_address(cand):
            return cand
    return ""


def detect_network_proxy(vals, pac=True, wpad=None):
    """Restricted-network support: many Wi-Fi networks (offices, hotels,
    campuses) block DIRECT internet and require all traffic to go through
    the network's own proxy (WPAD/PAC or a manually configured one). When
    HookIP replaces that setting, its own direct connects would all fail —
    so detect the network's proxy BEFORE overwriting and tunnel through it.

    Returns 'host:port' or ''. Never raises (a malformed AutoConfigURL
    raising ValueError used to abort Start outright).

    Precedence mirrors Windows: an http(s) AutoConfigURL PAC outranks the
    stored manual ProxyServer; a failed PAC fetch still allows WPAD
    discovery instead of aborting the whole detection.

    pac=False skips the network fetches (PAC up to 4 s and WPAD discovery)
    and reads only a manual ProxyServer when no AutoConfigURL is active —
    that part is what the UI thread may call synchronously; the fetches
    belong on a worker. `wpad`: explicit original auto-detect state
    (True/False); None asks Windows now. Passing the Start-time snapshot
    matters because HookIP clears the WPAD flag before the late worker
    detection runs.
    """
    try:
        acu = str(vals.get("AutoConfigURL") or "")
        _acu_http = bool(acu.lower().startswith(("http://", "https://"))
                         and _lan_address(acu))
        # 1. PAC first (Windows precedence: AutoConfigURL outranks manual
        # ProxyServer). Only http/https schemes — a file:// (or ftp://)
        # AutoConfigURL passed _lan_address and used to be fetched
        # directly. NOTE the first match is best-effort: a PAC script can
        # return different proxies per condition; we cannot evaluate JS.
        # (Skipped entirely when pac=False — see docstring.)
        if pac and _acu_http:
            import re
            pac_text = ""
            try:
                pac_text = _fetch_pac_text(acu, timeout=4)
            except Exception:  # noqa: BLE001 — unreachable PAC must not
                pac_text = ""  # skip WPAD or the manual fallback below
            if pac_text:
                # PAC entries separate with ',' ("PROXY a:1, PROXY b:2");
                # [^;\s]+ does not include ',' but rstrip guards stray
                # punctuation around a hand-written PAC entry.
                for cand in re.findall(r"PROXY\s+([^;\s]+:\d+)", pac_text,
                                       re.IGNORECASE):
                    cand = _clean_upstream(cand.rstrip(",;"))
                    if cand and _lan_address(cand):
                        return cand
                # a PAC may also say 'PROXY proxy.corp.local' with NO port —
                # per the PAC spec that means port 80; the old regex needed a
                # :port and simply missed such networks (HookIP then detected
                # NO proxy and every direct connect failed). Only taken when
                # nothing with an explicit port matched (explicit wins).
                for cand in re.findall(r"PROXY\s+([^;\s]+)", pac_text,
                                       re.IGNORECASE):
                    cand = _clean_upstream(cand.rstrip(",;"))
                    if cand and ":" not in cand and _lan_address(cand):
                        return cand + ":80"
        # 2. WPAD auto-detect: invisible in ProxyServer/AutoConfigURL.
        # Only on the worker (pac=True): WinHTTP discovery may block on
        # DHCP/DNS for seconds.
        if pac:
            _wpad_on = read_wpad_detect() if wpad is None else bool(wpad)
            if _wpad_on:
                cand = _winhttp_autodetect_proxy()
                if cand:
                    cand = _clean_upstream(cand)
                    if cand and _lan_address(cand):
                        return cand
        # 3. manual proxy: '1.2.3.4:8080' or 'http=…;https=…' form.
        # IGNORED when an http(s) AutoConfigURL is active: the PAC
        # outranks ProxyServer in Windows, so the old first-match manual
        # branch returned a stale host and never even fetched the PAC (and
        # the UI-thread pac=False pass adopted that stale host before the
        # worker could find the PAC's real proxy).
        # socks= segments are SKIPPED: _via_upstream speaks HTTP CONNECT,
        # pointed at a SOCKS port it would send plain HTTP into a SOCKS
        # listener and every connection would fail oddly. When Windows
        # names different HTTP and HTTPS proxies, prefer the HTTPS entry
        # (HookIP's primary traffic is TLS); the HTTPS server generally
        # accepts the proxy's plain-HTTP requests too.
        ps = str(vals.get("ProxyServer") or "")
        if not _acu_http and vals.get("ProxyEnable") and ps:
            if "=" in ps:
                mapping = {}
                for part in ps.split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        k = k.strip().lower()
                        if k in ("http", "https") and v.strip():
                            mapping[k] = v.strip()
                segs = [mapping[k] for k in ("https", "http")
                        if k in mapping]
                if not segs:
                    segs = [s.split("=", 1)[1].strip()
                            for s in ps.split(";")
                            if "=" in s
                            and not s.strip().lower().startswith("socks")]
            else:
                segs = [ps]
            for seg in segs:
                seg = _clean_upstream(seg)
                if seg and _lan_address(seg):
                    return seg
    except Exception:  # noqa: BLE001 — detection is best-effort, never fatal
        pass
    return ""


def _clean_upstream(addr):
    """Normalize a candidate upstream proxy to 'host:port' — a scheme
    prefix ('http://') or embedded user:pass@ would break _via_upstream,
    which splits on ':' and would resolve 'http' as the host."""
    a = str(addr or "").strip()
    if "://" in a:
        a = a.split("://", 1)[1]
    if "@" in a:
        a = a.rpartition("@")[2]
    return a.strip("/")


def remove_proxy():
    """Last-resort cleanup: switch Windows back to a direct connection and
    drop HookIP's OWN dead pointer values.

    "Direct" is the DISABLED switch: the address in the same key is inert
    for WinINET then, BUT .NET clients (HttpWebRequest/HttpClient) read
    ProxyServer regardless of the switch, so a stale HookIP loopback
    address left behind kept breaking them after a "successful" restore
    (measured: ProxyEnable=0 with ProxyServer still naming the dead port).
    Only a pointer that is PROVABLY HookIP's is deleted: a loopback
    ProxyServer with no listener, or a loopback PAC URL in HookIP's own
    URL shape. A foreign stored server/PAC, or a loopback proxy that
    really answers (Clash/Fiddler/V2Ray), is left exactly as found.
    """
    w: dict[str, object] = {"ProxyEnable": 0}
    try:
        cur = read_current() or {}
        ps = str(cur.get("ProxyServer") or "").strip()
        ac = str(cur.get("AutoConfigURL") or "").strip()
        lp = loopback_listener_port(ps)
        ps_own = False
        if ps:
            if lp is not None and not proxy_port_listening(lp):
                ps_own = True
            elif not ac and is_dead_hookip_entry(cur):
                ps_own = True
        if ps_own:
            w["ProxyServer"] = _ABSENT
        if ac and _hookip_pac_port(ac)[1]:
            w["AutoConfigURL"] = _ABSENT
    except Exception:      # noqa: BLE001 - cleanup must still disable
        pass
    _write(w)


# ----------------------------------------------------------------------
# SINGLE INSTANCE — with a SQUAT RESCUE. Both names are well-known; a
# bare mutex is NOT proof another HookIP is alive: any local tool could
# pre-create the well-known mutex name and HookIP would exit on every
# launch with 'already running' (a free local Denial-of-Service). A live
# HookIP ALWAYS keeps the paired activation event open — mutex present
# + event absent means the holder is dead or faked, so the launcher
# falls back to an alternate name pair instead of giving up forever.
INSTANCE_MUTEX = "HookIP_Instance_Mutex"
INSTANCE_MUTEX_ALT = "HookIP_Instance_Mutex_B"
ACTIVATE_EVENT = "HookIP_Activate_Event"
ACTIVATE_EVENT_ALT = "HookIP_Activate_Event_B"
# the pair actually in use (set by acquire_single_instance_resilient so
# _watch_activation / notify_running_instance address the SAME object)
CHOSEN_ACTIVATE_EVENT: str = ACTIVATE_EVENT
ERROR_ALREADY_EXISTS = 183
EVENT_MODIFY_STATE = 0x0002


def forced_stop_event_name(pid):
    """Named event the WATCHDOG sets when it had to restore the internet
    because the app stopped answering.

    WHY: an "unresponsive" restore used to leave the app alive and
    `running` True. When a wedged UI thread finally thawed, its drift
    guard saw a system proxy it did not write and re-applied HookIP - the
    internet went back to the frozen proxy, the (respawned) watchdog
    restored again 40 s later, and the user watched it flap. The app
    watches this event and STOPS cleanly instead of fighting.
    """
    try:
        return f"HookIP_ForcedStop_{int(pid)}"
    except (TypeError, ValueError):
        return "HookIP_ForcedStop_0"


def wait_forced_stop(handle, timeout_ms=1000):
    """App side: True when the watchdog asked this session to stop."""
    if not handle:
        return False
    try:
        return _k32.WaitForSingleObject(handle, int(timeout_ms)) == 0
    except OSError:
        return False


def file_readable_now(path):
    """True when a file can be OPENED for reading right now.

    Asked by the crash-restore belt: a restore script Windows cannot read is
    exactly as useless as a missing one. `spring` must never be read as
    "restorable" just because the path exists.
    """
    if os.name != "nt":
        return os.access(path, os.R_OK)
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                    ctypes.c_uint32, ctypes.c_void_p,
                                    ctypes.c_uint32, ctypes.c_uint32,
                                    ctypes.c_void_p]
        k32.CreateFileW.restype = ctypes.c_void_p
        h = k32.CreateFileW(os.fspath(path), 0x80000000,     # GENERIC_READ
                             0x1 | 0x2 | 0x4,               # share all
                             None, 3, 0x80, None)           # OPEN_EXISTING
        if not h or h == ctypes.c_void_p(-1).value:
            return False
        k32.CloseHandle(ctypes.c_void_p(h))
        return True
    except Exception:      # noqa: BLE001 - uncertainty -> not usable
        return False


def _close_quietly(handle):
    """CloseHandle that never raises and treats an already-closed handle
    (NULL / invalid) as success."""
    if not handle:
        return True
    try:
        return bool(_k32.CloseHandle(handle))
    except Exception:      # noqa: BLE001 - exit path
        return False


def signal_forced_stop(pid):
    """Watchdog side: ask the app to stop. Returns True when signalled.

    Best effort by design: a fully wedged app cannot react, and the
    restore already happened - this only prevents the FIGHT after it
    recovers."""
    if os.name != "nt":
        return False
    h = None
    try:
        h = _k32.OpenEventW(EVENT_MODIFY_STATE, False,
                            forced_stop_event_name(pid))
        if not h:
            return False
        return bool(_k32.SetEvent(h))
    except OSError:
        return False
    finally:
        if h:
            try:
                _k32.CloseHandle(h)
            except OSError:
                pass

def create_instance_mutex(name):
    """CreateMutexW(name) plus the "already exists" verdict, taken from a
    CAPTURED last error.

    The old acquire code read ctypes.get_last_error() one or more calls
    after CreateMutexW. With use_last_error=True ctypes restores the
    saved error after EVERY foreign call, so a late CloseHandle or a
    successful OpenEventW in the grace loop overwrote it with 0: a mutex
    that was NOT ours could be mistaken for the primary and returned as
    a handle, and the distinct-instance check lost its only signal.
    Returns (handle_or_None, already_exists)."""
    handle = _k32.CreateMutexW(None, False, name)
    already = ctypes.get_last_error() == ERROR_ALREADY_EXISTS
    if already and handle:
        # not ours and of no use: close it now, never hand it back
        try:
            _k32.CloseHandle(handle)
        except Exception:      # noqa: BLE001 - exit path
            pass
        handle = None
    return handle, already


def acquire_single_instance():
    """Hold a named mutex for the app's lifetime.

    Returns the handle, None if another HookIP instance is running, or
    False when the mutex could not be created for another reason — the
    old code returned None for a NULL handle too, and run() then
    reported 'already running' for a plain CreateMutexW failure."""
    handle, already = create_instance_mutex(INSTANCE_MUTEX)
    if already:
        return None
    if not handle:
        return False
    return handle

def acquire_single_instance_resilient():
    """Acquire the single-instance mutex, falling back to an alternate
    name pair when the primary is held by a DEAD or FAKED owner.

    Returns (handle_or_None_or_False, activate_event_name) — the same
    contract as acquire_single_instance plus the event name THIS run
    must create and signal.

    Why not just the primary mutex: a live HookIP always keeps the
    paired activation event open. Mutex present + event absent means the
    holder is a killed process (kernel cleanup lag / crash) or another
    program pre-creating the well-known name — the latter is a one-line
    local DoS that used to block HookIP from starting FOREVER. The
    alternate pair is taken instead; two simultaneous live HookIPs can
    still never happen, because a genuine second instance finds BOTH
    pairs held."""
    global CHOSEN_ACTIVATE_EVENT
    handle = acquire_single_instance()
    if handle is not None and handle is not False:
        CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT
        return handle, ACTIVATE_EVENT
    if handle is False:
        CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT
        return False, ACTIVATE_EVENT
    # primary taken — is there a LIVE HookIP behind it? (it would have
    # the paired event open). WAIT briefly before calling it dead: a
    # just-started instance holds the mutex first and creates its event
    # only after Tk has built the window. The old instant fallback let
    # two rapid launches open TWO full HookIP windows (flicker, one X
    # hides while the other stays up), so a startup event gets a grace
    # window before the dead/faked rescue path is allowed.
    ev = None
    for _ in range(30):                 # ~1.5 s
        ev = _k32.OpenEventW(EVENT_MODIFY_STATE, False, ACTIVATE_EVENT)
        if ev:
            break
        time.sleep(0.05)
    if ev:
        _k32.CloseHandle(ev)
        CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT
        return None, ACTIVATE_EVENT
    # dead/faked holder — take the alternate pair if free. The verdict
    # comes from create_instance_mutex (captured last error), NOT from a
    # later get_last_error(): OpenEventW above leaves the error at 0.
    h2, alt_exists = create_instance_mutex(INSTANCE_MUTEX_ALT)
    if h2:
        CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT_ALT
        return h2, ACTIVATE_EVENT_ALT
    if alt_exists:
        # the alternate is ALSO held — live HookIP behind it (it would
        # keep the alternate event open), or a double squat. A double
        # squat must NOT read as 'already running' (that is the exact
        # lie this rescue exists to prevent) — only a paired event
        # convinces us.
        ev2 = _k32.OpenEventW(EVENT_MODIFY_STATE, False, ACTIVATE_EVENT_ALT)
        if ev2:
            _k32.CloseHandle(ev2)
            CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT_ALT
            return None, ACTIVATE_EVENT_ALT
        CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT
        return False, ACTIVATE_EVENT
    # no mutex could be created at all: report 'cannot create' honestly
    CHOSEN_ACTIVATE_EVENT = ACTIVATE_EVENT
    return False, ACTIVATE_EVENT

def create_forced_stop_event(pid):
    """App side: create (and return) the handle the watchdog signals."""
    if os.name != "nt":
        return None
    try:
        return _k32.CreateEventW(None, True, False, forced_stop_event_name(pid))
    except OSError:
        return None


# ---- second-launch protocol: REQUEST a show, await the ACK --------------
# The bare activation event cannot report a failure: the second process
# exited in silence whether the live instance was listening or not -
# "I clicked the exe again and nothing happened". The launcher now also
# waits on the live instance's ACK event, which is set only after the
# window is really coming up.
ACTIVATE_ACK_EVENT = "HookIP_Activate_Ack_v1"
ACTIVATE_ACK_EVENT_ALT = "HookIP_Activate_Ack_v1b"


def _ack_event_for(event_name):
    """The ACK event that pairs with an activation event name.

    The alternate pair is "..._Event_B", not a lowercase suffix: matching
    only "b" gave BOTH pairs the same ACK name, so a second launch could
    read an acknowledgement meant for the other instance."""
    return (ACTIVATE_ACK_EVENT_ALT
            if str(event_name or "").upper().endswith("_B")
            else ACTIVATE_ACK_EVENT)


def request_activation(event_name=None, timeout_s=3.0):
    """Ask the live instance to show itself; True when it ANSWERED.

    A bare SetEvent cannot fail visibly: the second process exited in
    silence whether the live instance was listening or not - "I opened it
    again and nothing happened". This sets the request event (the one the
    live instance already waits on) and then waits for the live instance
    to report that it received and is showing the window; no answer means
    the caller must TELL the user instead of vanishing."""
    if os.name != "nt":
        return False
    ev_name = event_name or CHOSEN_ACTIVATE_EVENT
    req = ack = None
    try:
        # a STALE ack from an earlier launch must not answer for this one
        ack = _k32.CreateEventW(None, False, False, _ack_event_for(ev_name))
        if ack:
            _k32.ResetEvent(ack)
        req = _k32.OpenEventW(EVENT_MODIFY_STATE, False, str(ev_name))
        if not req:
            return False
        if not _k32.SetEvent(req):
            return False
        if not ack:
            return False
        return _k32.WaitForSingleObject(ack, int(max(0.2, timeout_s) * 1000)) == 0
    except Exception:      # noqa: BLE001 - never break a launch
        return False
    finally:
        for h in (req, ack):
            if h:
                try:
                    _k32.CloseHandle(h)
                except Exception:
                    pass


_INSTANCE_HANDLES = []
_INSTANCE_HANDLES_LOCK = threading.Lock()


def remember_instance_handles(*handles):
    """Keep the single-instance mutex / activation handles for release.
    A handle is listed ONCE: a duplicate entry made release close the
    same kernel handle twice - the second CloseHandle is an error, and
    with handle recycling it could land on an unrelated handle."""
    with _INSTANCE_HANDLES_LOCK:
        for h in handles:
            if h and h not in _INSTANCE_HANDLES:
                _INSTANCE_HANDLES.append(h)


def release_instance_handles():
    """Close the mutex + activation event a CLOSING instance holds.

    Windows frees them on process exit, but a graceful close should not
    leave the well-known objects behind for the few ms it takes the
    process to tear down - a launch in that window would find a mutex
    plus an open activation event, call the app 'running', and exit
    silently. Returns how many handles were closed. The list is drained
    under a lock first so two callers can never close one handle twice."""
    with _INSTANCE_HANDLES_LOCK:
        held = list(_INSTANCE_HANDLES)
        _INSTANCE_HANDLES.clear()
    n = 0
    for h in held:
        try:
            if _k32.CloseHandle(h):
                n += 1
        except Exception:      # noqa: BLE001 - exit path
            pass
    return n


def notify_running_instance(event_name=None):
    """Signal the running instance to show its window. True on success.

    event_name defaults to the pair the RESILIENT acquisition chose — a
    fallback-mode run must be woken on ITS event, not the primary."""
    ev = _k32.OpenEventW(EVENT_MODIFY_STATE, False,
                         event_name or CHOSEN_ACTIVATE_EVENT)
    if not ev:
        return False
    ok = bool(_k32.SetEvent(ev))
    _k32.CloseHandle(ev)
    return ok


def pac_url_is_ours(ac, port, token):
    """True only for HookIP's EXACT PAC URL (scheme, host, port and path).

    THE TOKEN IS NOT A SECRET AND NOT A PROOF: it sits in plain sight in
    HKCU, so any same-user program can read it and point AutoConfigURL at
    `http://evil.example/<token>.pac`. A `token in url` test calls that
    "ours", which is precisely the silent PAC bypass the anti-tamper check
    must catch (the fast guard and _is_ours disagreeing about the same
    value was a real conflict). Compare the whole URL instead: HookIP
    writes this string verbatim and Windows never reformats it.
    """
    if not (ac and port and token):
        return False
    return str(ac).strip() == f"http://127.0.0.1:{port}/{token}.pac"


def _is_ours(vals, port=None, pac_token=""):
    """Is this proxy configuration one HookIP set itself?

    Exact match on 127.0.0.1:{port} plus the PAC token — the old
    startswith('127.0.0.1') heuristic counted a local Clash/Fiddler/
    V2Ray as HookIP's, and a subsequent stop/restore then WIPED that
    other tool's configuration (backup() skipped saving it). When the
    port/token are unknown the heuristic stays as a last resort, but
    every in-app caller passes both."""
    ps = str(vals.get("ProxyServer") or "")
    ac = str(vals.get("AutoConfigURL") or "")
    if port:
        ps_ours = ps == f"127.0.0.1:{port}"
        # EXACT PAC URL, not just 'contains the token': another local tool
        # can read the token from the registry and point AutoConfigURL at
        # its own host/path/token.pac. Matching only token+suffix would
        # call that 'ours' and let it silently bypass HookIP.
        ac_ours = pac_url_is_ours(ac, port, pac_token)
        if ps or ac:
            # ALL configured mechanisms must be ours. A PAC outranks the
            # manual proxy in WinINET, so 'ProxyServer is ours' + a foreign
            # AutoConfigURL is a SILENT bypass in manual/both mode (and
            # '_is_ours' used to say true). Conversely, a foreign manual
            # proxy means the state has drifted even if the PAC is ours.
            #
            # EXCEPT A STORED-BUT-DISABLED SERVER: apply_pac() writes
            # ProxyEnable=0 and leaves the user's old ProxyServer value in
            # place (None = "leave alone" in _write), and WinINET ignores
            # ProxyServer while the switch is off. Rejecting the exact
            # HookIP PAC URL because of that inert leftover made the app
            # call its OWN live PAC "not ours": the drift guard raised a
            # phantom bypass/tamper and queued needless re-applies every
            # tick, and restore paths refused the stale entry. Only an
            # explicit ProxyEnable=0 makes the manual value inert; a
            # missing ProxyEnable (unknown) stays conservative.
            _pe = vals.get("ProxyEnable")
            _manual_in_use = (_pe is None) or bool(_pe)
            if ps and not ps_ours and (_manual_in_use or not ac_ours):
                return False
            if ac and not ac_ours:
                return False
            # manual-only mode: ProxyEnable=0 means Windows is NOT using
            # HookIP even though the saved ProxyServer string still says
            # 127.0.0.1. PAC mode legitimately has ProxyEnable=0 (the PAC
            # is active via AutoConfigURL), and both mode keeps the PAC.
            if (ps_ours and not ac_ours and "ProxyEnable" in vals
                    and not vals.get("ProxyEnable")):
                return False
            return bool(ps_ours or ac_ours)
        return False
    # heuristic fallback (no port context available)
    return ps.startswith("127.0.0.1") or ("127.0.0.1" in ac and ".pac" in ac)


def loopback_listener_port(ps):
    """Port of a plain 127.0.0.1:<p> / localhost:<p> / [::1]:<p> value, or
    None. Used by the dead-entry check and by the tests that must never
    touch a port where ANOTHER program happens to listen."""
    s = str(ps or "").strip()
    if not s or "=" in s or "/" in s:      # ProxyServer LISTS are not simple
        return None
    host, sep, port = s.rpartition(":")
    if not sep or not port.isdigit():
        return None
    if host.strip("[]").lower() not in ("127.0.0.1", "localhost", "::1"):
        return None
    return int(port)


def is_dead_hookip_entry(vals):
    """True when the registry points at a LOOPBACK proxy WITH NO LISTENER -
    i.e. a HookIP session that died (crash, End task, power loss) or a
    crashed session that used a different port/token than this one.

    THE RESTORE HOLE: `is_stale_hookip` needs the backup's port/token to
    prove "ours". After an End-task the plaintext restore.cmd is often gone
    (Task Manager's End task can end the watchdog before it rewrites it) and
    the backup may be unreadable (degraded DPAPI key), so the match failed -
    the backup was then DISCARDED as "not ours" and the dead proxy
    survived every restart and shutdown.

    Only a port that ANSWERS nothing is treated as dead: a local
    Clash/Fiddler/V2Ray listener is alive and its configuration is
    never touched. Returns False on any uncertainty.
    """
    try:
        if not vals or not vals.get("ProxyEnable") and not vals.get(
                "AutoConfigURL"):
            return False
        ac = str(vals.get("AutoConfigURL") or "")
        if ac:
            # ONLY A LOOPBACK PAC IN HOOKIP'S OWN URL SHAPE IS OURS: a
            # remote PAC could imitate any marker, and another local
            # tool's PAC ('/proxy.pac') is never ours to "fix". The shape
            # check accepts the token form HookIP really writes.
            port, _ok = _hookip_pac_port(ac)
            if not _ok:
                return False
        else:
            _lp = loopback_listener_port(vals.get("ProxyServer"))
            if _lp is None:
                return False
            port = _lp
        if not str(port).isdigit():
            return False
        return not proxy_port_listening(int(port))
    except Exception:      # noqa: BLE001 — uncertainty must never "fix" things
        return False


def _cmd_value(v):
    """A proxy value safe to embed in a double-quoted reg.exe argument in
    restore.cmd. A quote or CR/LF in the LIVE registry value used to be
    copied verbatim: it closed the /d "..." argument and the rest of the
    value parsed as a NEW command (injection into the crash-restore script
    that runs at next sign-in). Those chars are never legitimate in a
    proxy host/bypass/PAC URL, so they are stripped (reg.exe has no
    reliable quote escape on a .cmd command line)."""
    bad = {chr(34), chr(13), chr(10)}
    # cmd.exe expands %VAR% even INSIDE double quotes. A PAC URL carrying
    # percent-escapes ('%20') or a literal '%' was silently rewritten (or
    # eaten when the name did not exist) by the recovery script, so the
    # restored config differed from the backed-up original. Double every
    # '%' for the batch layer; reg.exe then receives the single literal.
    return "".join(c for c in str(v or "")
                   if ord(c) >= 0x20 and c not in bad).replace("%", "%%")


def _write_restore_cmd(vals, port=None, conn_blob=None):
    # NOTE: ProxyServer values that embed credentials are STRIPPED here —
    # the cmd is a plaintext recovery artifact by nature (reg.exe must read
    # it), and writing 'user:***@host' would make *** the literal password
    # after a crash restore. host:port survives; auth re-prompts. The
    # complete unmasked values live only in the ENCRYPTED proxy backup.
    lines = ["@echo off", "rem HookIP restore v2"]
    lines.append(f'reg add "HKCU\\{KEY_PATH}" /v ProxyEnable /t REG_DWORD /d {1 if vals.get("ProxyEnable") else 0} /f')
    for _name in ("ProxyServer", "ProxyOverride", "AutoConfigURL"):
        _v = vals.get(_name)
        if _v == _ABSENT:
            # the snapshot proved the key was absent: clear it
            lines.append(f'reg delete "HKCU\\{KEY_PATH}" /v {_name} /f >nul 2>&1')
        elif _v is None:
            # UNKNOWN (never observed): leave it alone - a delete here
            # wiped values the backup never looked at
            continue
        elif str(_v):
            _cmd_v = strip_creds(str(_v)) if _name == "ProxyServer" else str(_v)
            lines.append(f'reg add "HKCU\\{KEY_PATH}" /v {_name} /t REG_SZ /d "{_cmd_value(_cmd_v)}" /f')
        else:
            # "" is a VALUE (an empty URL/override list): store it as such
            lines.append(f'reg add "HKCU\\{KEY_PATH}" /v {_name} /t REG_SZ /d "" /f')
    lines.append(f'reg delete "HKCU\\{RUNONCE_PATH}" /v {RUNONCE_NAME} /f >nul 2>&1')
    # the ORIGINAL Connections blob (WPAD flag included) — the apply side
    # may have cleared the auto-detect bit, so the script restores it
    # conn_blob: a REBUILD mid-session must use the original blob from
    # the encrypted backup — the live registry blob already has the
    # WPAD bit CLEARED by HookIP
    _cb = conn_blob if conn_blob is not None else _read_conn_blob()
    if _cb:
        lines.append(f'reg add "HKCU\\{CONN_KEY}" /v {CONN_BLOB_NAME} '
                     f'/t REG_BINARY /d "{_cb.hex()}" /f')
    # CLI-tool routing (optional): a crash restored via THIS script would
    # otherwise leave HTTP_PROXY/HTTPS_PROXY pointing at the dead port —
    # git/curl/pip would fail wholesale until the next HookIP launch.
    # VALUE-GUARDED deletes: reg query first, delete only when the value
    # contains OUR exact host:port — a foreign proxy value is never touched.
    # (NO_PROXY is deliberately NOT deleted here: without the HTTP/HTTPS
    # guard pair, a value-only match could hit the user's own entry; the
    # watchdog / next-launch paths clean it precisely instead.)
    if port:
        env_path = r"HKCU\Environment"
        for var in ("HTTP_PROXY", "HTTPS_PROXY"):
            lines.append(
                f'reg query "{env_path}" /v {var} 2>nul | '
                f'findstr /i /c:"http://127.0.0.1:{int(port)}" >nul && '
                f'reg delete "{env_path}" /v {var} /f >nul 2>&1')
    os.makedirs(os.path.dirname(restore_cmd_path()) or ".", exist_ok=True)
    # atomic: a truncated cmd in RunOnce runs HALF a script (the reg
    # delete lines execute, the restore adds do not) — a power loss
    # mid-write must not leave a cmd that only deletes our RunOnce marker
    tmp = restore_cmd_path() + f".{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write("\r\n".join(lines))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, restore_cmd_path())
    except OSError:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


def ensure_restore_safety():
    """Keep the crash-restore belt REAL while the proxy runs.

    A session that dies by "End task" (or a power cut) leaves the registry
    pointing at 127.0.0.1:<dead port>. The RunOnce entry written at Start
    is the only thing that fixes it at the next sign-in - and it is
    USELESS when the script it names is missing (Task Manager can end the
    watchdog before it rewrites the file; AV/OneDrive can quarantine the
    app folder) or when the value was never written at all. This re-checks
    BOTH (cheap: one stat + two registry calls) on the running session's
    periodic tick, so the belt is repaired instead of assumed.

    Never raises; returns True only when the script is READABLE and the
    RunOnce value names it. A script that cannot be rebuilt is a FAILURE:
    the old code re-armed RunOnce anyway and returned True, so a deleted
    backup + deleted script (AV quarantine, a cleaner) looked healed while
    a crash would have left the dead proxy in place for good."""
    # READABILITY, not existence: an icacls /reset /T style inheritance
    # reset leaves the folder inaccessible - the script exists and the
    # app cannot open it, so a crash restore would silently do nothing.
    ok = os.path.isfile(restore_cmd_path()) \
        and file_readable_now(restore_cmd_path())
    if not ok:
        try:
            ok = bool(rebuild_restore_cmd()
                      and file_readable_now(restore_cmd_path()))
        except Exception:       # noqa: BLE001 - a repair must never raise
            ok = False
    if not ok:
        # arming RunOnce at a script that does not exist is worse than
        # nothing: it hides the failure until the next crash
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_PATH, 0,
                            winreg.KEY_QUERY_VALUE) as k:
            val, _t = winreg.QueryValueEx(k, RUNONCE_NAME)
        if str(val or "") != f'"{restore_cmd_path()}"':
            ok = False
    except OSError:
        ok = False
    if not ok:
        try:
            set_runonce()
        except Exception:       # noqa: BLE001 - reported through the result
            return False
    return True


def rebuild_restore_cmd():
    """Re-create restore.cmd from the ENCRYPTED backup. A mid-session
    drift repair cannot do it through backup(): with a backup on disk and
    the registry already ours, backup() returns early — so a restore.cmd
    deleted while HookIP runs (an AV quarantine, a cleaner, a user) stayed
    missing for the whole session while the RunOnce entry still pointed at
    it. The original Connections blob comes from the backup payload (the
    live blob has the WPAD bit cleared). True when the script exists
    afterwards; never raises."""
    try:
        with open(backup_path(), "r", encoding="utf-8") as fh:
            raw = fh.read()
        vals = _parse_backup_text(raw)
        if not isinstance(vals, dict):
            return False
        meta = vals.get("_hookip")
        port = meta.get("port") if isinstance(meta, dict) else None
        if not (isinstance(port, int) and not isinstance(port, bool)
                and 1 <= port <= 65535):
            port = None
        blob_hex = vals.get(_CONN_BLOB_KEY)
        blob = None
        if isinstance(blob_hex, str) and blob_hex:
            try:
                blob = bytes.fromhex(blob_hex)
            except ValueError:
                blob = None
        _write_restore_cmd(vals, port=port, conn_blob=blob)
        return os.path.isfile(restore_cmd_path())
    except Exception: # noqa: BLE001 — a repair helper must never raise
        return False


def set_thread_description(name):
    """Tag the CALLING thread with a Win32 thread description — the
    human-readable string a debugger shows in its Threads pane instead
    of '<unknown thread start>'. Call it as the FIRST statement of a
    worker's target so an attached WinDbg session reads 'hookip-netwatch'
    rather than a wall of identical unknown threads.

    Best-effort by design: never raises, silently no-ops when the API is
    unavailable (pre-1607 Windows) or fails — a naming failure must
    never break a worker."""
    try:
        _k32.SetThreadDescription(_k32.GetCurrentThread(), str(name))
    except (AttributeError, OSError, TypeError):
        pass


def set_runonce():
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUNONCE_PATH) as k:
            winreg.SetValueEx(k, RUNONCE_NAME, 0, winreg.REG_SZ,
                              f'"{restore_cmd_path()}"')
    except OSError:
        pass


def clear_runonce():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUNONCE_PATH, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RUNONCE_NAME)
    except OSError:
        pass
    try:
        os.remove(restore_cmd_path())
    except OSError:
        pass


# ----------------------------------------------------------------------
class Watchdog:
    """Owns the crash-safety watchdog child processes.

    v3: TWO independent children (twins) watch the app, plus a 2 s
    heartbeat event the children monitor:
    - each child alone restores the proxy the moment the app process
      dies (instant reaction via WaitForMultipleObjects);
    - if one child is killed first (Task Manager 'End task' on one of
      the identical-looking HookIP.exe rows, an AV heuristic kill, OOM),
      the twin keeps protecting;
    - the beat thread consults the app's liveness probe (UI heartbeat +
      proxy listener), so a frozen UI or dead listener stops the beat;
    - the children also probe the app window with WM_NULL and restore a
      frozen window in under a second; a wedged process with no
      answering window falls back to ~40 s of heartbeat silence.
    Twins dedupe the restore/notify through a named event (watchdog.py)."""

    def __init__(self):
        self._event = None
        self._beat = []      # one auto-reset beat event per child
        self._beat_stop: Any = None   # Event (or a duck-typed fake in tests)
        self._beat_thread = None
        # Optional app-supplied liveness predicate. The beat thread used to
        # signal every 2 s unconditionally from its own daemon thread, so a
        # frozen UI (or a wedged proxy listener) still looked alive to the
        # children forever. With a probe set, a false answer suppresses the
        # beat and the children's watchdog timeout can fire.
        self._liveness_probe = None
        self._lock = threading.RLock()
        self._procs = []
        self._proc = None
        self.event_name = None
        self.beat_name: Any = None    # str once children spawn; None before
        # completion hooks: fired from the closing worker (the stop-event
        # reaper and the beat-handle retirer) so a caller - on_close - can
        # wait (bounded) for the handles to really be closed before the
        # process exits, instead of leaving the named objects behind
        self._on_handles_closed = threading.Event()
        self._close_waiters = []

    @staticmethod
    def _handles_idle(ev, beat, procs) -> bool:
        """True when this Watchdog owns no handle at all right now. ONE
        rule for when_handles_closed() and wait_handles_closed(): the two
        used to disagree (a live child process is a handle too), so a wait
        could return True while the reaper still had to terminate and
        close a child."""
        if ev is not None or beat:
            return False
        for p in (procs or ()):
            try:
                if p.poll() is None:
                    return False
            except Exception:      # noqa: BLE001 - a fake child: no poll
                return False
        return True

    def when_handles_closed(self, callback):
        """Run ``callback`` once every watchdog handle is closed. Fires
        at once when none is open. Returns a token for drop_close_waiter."""
        if not callable(callback):
            return
        idle = False
        with self._lock:
            if self._handles_idle(self._event, self._beat, self._procs):
                idle = True
                if self._event is None and not self._beat:
                    # nothing is open AND the stop-event reaper is not
                    # running: this cycle is complete NOW - set the flag
                    # under the same lock wait_handles_closed() reads it
                    # with (setting it outside left a window where a wait
                    # saw the old unset instance and timed out)
                    self._on_handles_closed.set()
            else:
                self._close_waiters.append(callback)
        if idle:
            # NOTHING IS OPEN: the cycle is complete at once, so the
            # completion flag is set BEFORE the callback (a callback that
            # asks wait_handles_closed() must see True, not hang)
            self._on_handles_closed.set()
            try:
                callback()
            except Exception:      # noqa: BLE001 - exit path
                pass

    def drop_close_waiter(self, callback):
        with self._lock:
            try:
                self._close_waiters.remove(callback)
            except ValueError:
                pass

    def _notify_handles_closed(self, cycle_flag=None):
        # the flag belongs to the CYCLE, not to the object: a straggler
        # worker of an earlier cycle sets only its own flag and runs the
        # waiters, while the cycle now running keeps wait_handles_closed()
        # blocked until ITS handles are closed. cycle_flag=None (external
        # caller) still sets the current flag.
        with self._lock:
            flag = cycle_flag if cycle_flag is not None \
                else self._on_handles_closed
            waiters = list(self._close_waiters)
            self._close_waiters = []
        flag.set()
        for cb in waiters:
            try:
                cb()
            except Exception:      # noqa: BLE001 - exit path
                pass

    def wait_handles_closed(self, timeout=2.5):
        """Block (bounded) until the CURRENT cycle's reaper/retirer closed
        every handle. True when nothing is left open."""
        end = time.monotonic() + max(0.0, float(timeout))
        while True:
            with self._lock:
                # an object that never ran a stop() cycle is idle NOW:
                # its fresh latch was never set, and waiting on it just
                # timed out (a no-handle Watchdog reported "not closed")
                if self._handles_idle(self._event, self._beat, self._procs):
                    self._on_handles_closed.set()
                flag = self._on_handles_closed
            if flag.wait(max(0.0, end - time.monotonic())):
                with self._lock:
                    # a later stop() swapped in a fresh (unset) flag: keep
                    # waiting for THAT cycle instead of reporting closed
                    if self._on_handles_closed is not flag:
                        continue
                    # the flag says the cycle finished; the handle table
                    # is the truth (a live child still holds a handle)
                    if self._handles_idle(self._event, self._beat,
                                          self._procs):
                        return True
                continue
            return False

    # BELOW-NORMAL STARTUP PRIORITY FOR THE WATCHDOG CHILDREN (Windows).
    # Two full Python interpreters start on every Start; spawning them at
    # normal priority put the whole machine's scheduler load INSIDE the
    # startup frame (measured: the CreateProcess calls plus their first
    # steps blocked the UI thread for up to ~1.8 s). They only wait on
    # events, so a lower priority costs nothing functionally.
    _BELOW_NORMAL = 0x00004000             # BELOW_NORMAL_PRIORITY_CLASS

    def _spawn(self, args, flags, env):
        try:
            proc = subprocess.Popen(args, creationflags=flags, close_fds=True,
                                    env=env)
        except OSError:
            return None
        try:
            if os.name == "nt":
                # best effort: a child that already exited (or a policy
                # that forbids it) just keeps the default priority
                # Popen wraps the process handle; typing does not know the
                # Windows-only attribute, hence the getattr dance
                _handle = getattr(proc, "_handle", None)
                if _handle:
                    ctypes.windll.kernel32.SetPriorityClass(
                        int(_handle), 0x00004000)   # BELOW_NORMAL
        except Exception:      # noqa: BLE001 - cosmetic scheduling hint
            pass
        return proc

    def set_liveness_probe(self, probe):
        """Install (or clear) a callable proving the app is responsive."""
        self._liveness_probe = probe if callable(probe) else None

    def _beat_loop(self):
        set_thread_description("hookip-beat")
        # SetEvent every 2 s while the watchdog owns beat events: the
        # children treat silence as 'app not responding'. ONE auto-reset
        # event wakes only ONE waiter per SetEvent — with two children on
        # a single event, one child could starve past 25 s + 15 s grace
        # and restore the proxy under a LIVE app. Each child now waits on
        # its OWN event and every tick signals both.
        # start()/stop() REBIND self._beat and self._beat_stop; snapshotting
        # both once meant a re-arm left this thread signalling the OLD
        # (closed) handles while the new children never saw a beat and
        # restored the internet under a LIVE app ~40 s later.
        while self._beat_stop is not None \
                and not self._beat_stop.wait(2.0):
            beats = list(self._beat)
            if not beats:
                return              # stop() cleared them: this chain is done
            probe = getattr(self, "_liveness_probe", None)
            if probe is not None:
                try:
                    alive = bool(probe())
                except Exception:      # noqa: BLE001 - broken probe = unhealthy
                    alive = False
                if not alive:
                    continue        # frozen UI / dead listener: let children see
            for h in beats:
                try:
                    _k32.SetEvent(h)
                except OSError:
                    # a dying beat handle must not kill the beat thread:
                    # 40 s later the watchdog would restore under a LIVE app
                    pass

    def _child_base_args(self):
        """Full command line for ONE watchdog child (the caller appends the
        per-child beat name) plus spawn flags/env. Shared by start() and
        ensure_pair() — the frozen/non-frozen branches used to live only
        in start(), which would have made a twin-only respawn a copy of
        this whole selection logic."""
        # the SAME file this process writes: the child restores from it
        backup, ppid = backup_path(), str(os.getpid())
        if getattr(sys, "frozen", False):
            # packaged exe: the exe itself understands --hookip-watchdog
            return ([sys.executable, WATCHDOG_FLAG, backup, ppid,
                     self.event_name], 0x08000000, None)
        pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        launcher = os.path.join(pkg_parent, "run_hookip.py")
        if os.path.isfile(launcher):
            return ([sys.executable, launcher, WATCHDOG_FLAG, backup, ppid,
                     self.event_name], 0x08000000, None)
        return ([sys.executable, "-c",
                 "import sys; from hookip.watchdog import main; main(*sys.argv[1:])",
                 backup, ppid, self.event_name],
                0x08000000, dict(os.environ, PYTHONPATH=pkg_parent))

    def ensure_pair(self):
        """Respawn only the DEAD watchdog twin(s), keeping any survivor
        running — the dashboard's re-arm used to call start(), whose
        stop() FIRST KILLS the healthy twin before respawning the pair,
        leaving a 1-2 s unprotected window and churning the stop/beat
        event names on every re-arm (a watchdog killed by an AV heuristic
        once per minute would mean the proxy was crash-unprotected for
        most of the session). Returns the number of children respawned;
        0 means 'run a full start() instead' (both dead, pair absent, or
        the beat loop already stopped). Identity-guarded against a
        concurrent stop()/start() like the birth verifier."""
        with self._lock:
            snapshot = list(getattr(self, "_procs", None) or [])
            beat = getattr(self, "_beat", None) or []
            beat_stop = getattr(self, "_beat_stop", None)
            if (len(snapshot) != 2 or len(beat) != 2 or beat_stop is None
                    or beat_stop.is_set() or not self.event_name):
                return 0
            alive = [p is not None and p.poll() is None for p in snapshot]
            if all(alive) or not any(alive):
                return 0
            base_args, flags, env = self._child_base_args()
            fresh = []
            respawned = 0
            for i, (p, is_alive) in enumerate(zip(snapshot, alive)):
                if is_alive:
                    fresh.append(p)
                else:
                    new_p = self._spawn(
                        base_args + [f"{self.beat_name}_{i}"], flags, env)
                    fresh.append(new_p)
                    if new_p is not None:
                        # a FAILED spawn is not a respawn: counting it made the
                        # app log 'crash protection kept' with both twins dead
                        respawned += 1
            if self._procs is snapshot:
                self._procs = fresh
                self._proc = next((p for p in fresh if p is not None), None)
            return respawned

    def start(self, port):
        with self._lock:
            self.stop()
            pid = os.getpid()
            # BUGFIX: the stop-event is manual-reset and a clean stop() SIGNALS
            # it. CreateEventW on the same name returned that still-signaled
            # event, so every watchdog spawned AFTER a stop→start cycle saw the
            # stop flag at birth and exited instantly — crash protection was
            # silently gone for the whole session. Unique name per start + an
            # explicit reset both prevent it.
            self._start_count = getattr(self, "_start_count", 0) + 1
            self.event_name = f"HookIP_Stop_{pid}_{port}_{self._start_count}"
            self.beat_name = f"HookIP_Beat_{pid}_{port}_{self._start_count}"
            self._on_handles_closed.clear()
            self._event = _k32.CreateEventW(None, True, False, self.event_name)
            if self._event:
                _k32.ResetEvent(self._event)
            # ONE auto-reset beat event per child: a SetEvent wakes exactly one
            # waiter, so with a shared event one twin could starve. Child i
            # waits on "<beat_name>_<i>"; _beat_loop signals both every tick.
            # self.beat_name stays the prefix (diagnostics name it in logs).
            self._beat = []
            beat_names = []
            for i in range(2):
                name = f"{self.beat_name}_{i}"
                h = _k32.CreateEventW(None, False, False, name)   # auto-reset
                if h:
                    self._beat.append(h)
                    beat_names.append(name)
            base_args, flags, env = self._child_base_args()
            # flags = CREATE_NO_WINDOW
            # TWO children: killing one (Task Manager end-task on the wrong
            # HookIP.exe row, AV heuristic) must not leave the proxy unwatched
            procs = []
            for i in range(2):
                extra = [beat_names[i]] if i < len(beat_names) else []
                procs.append(self._spawn(base_args + extra, flags, env))
            self._procs = procs
            self._beat_stop = threading.Event()
            self._beat_thread = threading.Thread(target=self._beat_loop, daemon=True,
                                                 name="hookip-beat")
            self._beat_thread.start()
            # a watchdog that died at birth (broken cwd / python) used to leave
            # crash protection silently OFF for the whole session — verify it
            # actually survived startup, and respawn once before giving up.
            # OFF THE CALLER'S THREAD: this slept 0.4 s inline, and
            # _refresh_dashboard calls start() on the UI thread — a dead
            # watchdog froze the window ~2 s per re-arm.
            # per-child full command lines (child i waits on its own beat
            # event, so a respawned child must get THAT child's name back)
            child_args = [base_args + ([beat_names[i]] if i < len(beat_names) else [])
                          for i in range(2)]

            def _verify(all_args, spawn_flags, spawn_env, snapshot):
                time.sleep(0.4)
                if self._procs is not snapshot:
                    return          # stop() ran meanwhile — do not respawn
                fresh = [p if (p is not None and p.poll() is None)
                         else self._spawn(all_args[i], spawn_flags, spawn_env)
                         for i, p in enumerate(snapshot)]
                if self._procs is snapshot:
                    self._procs = fresh
                    self._proc = next((p for p in fresh if p is not None), None)
            threading.Thread(target=_verify, args=(child_args, flags, env, procs),
                             daemon=True).start()

    def stop(self):
        reaps_left = 0
        wd = self

        def on_closed(cycle_flag=None):
            wd._notify_handles_closed(cycle_flag)
        reap_lock = threading.Lock()

        def _done(flag):
            # the stop-event and the beat handles are closed by DIFFERENT
            # workers; "all handles gone" is reported by whichever
            # finishes second (never from inside the lock). The flag is
            # THIS cycle's object (a later start/stop swapped in its own).
            nonlocal reaps_left
            with reap_lock:
                reaps_left -= 1
                last = reaps_left <= 0
            if last:
                on_closed(flag)
        with self._lock:
            # a new stop/start cycle opens new named handles: the "all
            # closed" latch starts over until THIS cycle's reapers finish.
            # The flag object itself is SWAPPED for a fresh one (never a
            # clear on a shared object): a straggler worker from an
            # EARLIER cycle setting the old flag would otherwise flip this
            # cycle's latch between clear() and the closes below. The
            # reapers capture the Event they belong to and set only it, so
            # wait_handles_closed() blocks until the CURRENT cycle's
            # handles are really closed.
            cycle_flag = threading.Event()
            self._on_handles_closed = cycle_flag
            beat_stop = getattr(self, "_beat_stop", None)
            if beat_stop:
                beat_stop.set()
            t = getattr(self, "_beat_thread", None)
            if t is not None and t.is_alive():
                t.join(1.0)          # stop beating before closing the beat handle
            procs = list(getattr(self, "_procs", None) or [])
            if not procs and getattr(self, "_proc", None):
                procs = [self._proc]
            reaped_event = None
            needs_worker = bool(self._event) or any(
                p is not None and getattr(p, "poll", lambda: None)() is None
                for p in procs)
            if self._event:
                event = self._event
                _k32.SetEvent(self._event)
                self._event = None
                reaped_event = event
            if needs_worker:
                reaps_left += 1
                # the onefile children react to the event instantly (~0.01 s) —
                # the wait-for-exit + terminate fallback runs on a WORKER: the
                # old inline 1.5 s poll blocked the UI thread on every Stop
                # (the children exit on the event by themselves; terminate()
                # only catches a child that ignored it)
                def _reap(ev=reaped_event, procs=tuple(procs),
                          flag=cycle_flag):
                    try:
                        deadline = time.time() + 1.5
                        while time.time() < deadline:
                            if all(p is None or p.poll() is not None
                                   for p in procs):
                                break
                            time.sleep(0.05)
                        if ev is not None:
                            _close_quietly(ev)
                        for p in procs:
                            if p and p.poll() is None:
                                try:
                                    p.terminate()
                                except OSError:
                                    pass
                        for p in procs:
                            if p is None:
                                continue
                            try:
                                if hasattr(p, "wait") and callable(p.wait):
                                    p.wait(timeout=0.5)
                            except (OSError, subprocess.SubprocessError):
                                pass
                            try:
                                if hasattr(p, "close") and callable(p.close):
                                    p.close()
                            except (OSError, ValueError):
                                pass
                    finally:
                        _done(flag)
                threading.Thread(target=_reap, daemon=True).start()
            self._procs = []
            self._proc = None
            # The beat handles are handed to a RETIRER instead of closed
            # inline: the beat thread can be past its join timeout (or a
            # join from the beat thread itself fails) and still be about to
            # SetEvent() the list it copied — closing the handle under it
            # was a use-after-close (recycled-handle signal). The retirer
            # joins the thread in the background (bounded) and closes the
            # handles only after it is really gone; the parked list is
            # never cleared, so two stop() calls cannot close one handle
            # twice.
            retired_beat = list(getattr(self, "_beat", None) or [])
            self._beat = []
            if retired_beat:
                reaps_left += 1

                def _retire(beat=tuple(retired_beat), thread=t,
                            flag=cycle_flag):
                    try:
                        if (thread is not None and hasattr(thread, "join")
                                and thread.is_alive()
                                and thread is not threading.current_thread()):
                            try:
                                thread.join(2.0)
                            except RuntimeError:
                                pass
                        for _h in beat:
                            _close_quietly(_h)
                    finally:
                        _done(flag)
                threading.Thread(target=_retire, daemon=True,
                                 name="hookip-beat-reap").start()
        if reaped_event is None and reaps_left <= 0:
            # no stop-event was open: the handles are closed right now, so
            # a caller that must not leave the names behind can go on
            on_closed(cycle_flag)

    def alive(self):
        return any(p is not None and p.poll() is None
                   for p in getattr(self, "_procs", []))

    def watchers(self):
        """Number of live watchdog children (0–2) — for Diagnostics."""
        return sum(1 for p in getattr(self, "_procs", [])
                   if p is not None and p.poll() is None)
