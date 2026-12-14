"""HookIP desktop app (tkinter, dark theme)."""
import glob
import math
import os
import queue
import re
import secrets
import sys
import types
import socket
import subprocess
import threading
import time
import random
import platform
import struct
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from . import __version__, __build_id__, APP_NAME
from . import dnsmsg
from . import logutil
from . import faq
from . import clipboard as _clipboard
from .config import Config, SETTINGS_PATH, DEFAULTS, APP_DIR as _APP_DIR
from .logutil import Log
from .perf import profile
# PROXY/DOTH DEFERRED (exe load speed): the proxy->doh chain drags ssl,
# ipaddress and the DoH machinery in ~15-20 ms early, and — more
# importantly — PyInstaller bundles them into the same onefile archive
# either way, so the saving is import CPU only. Stats/ProxyServer are
# imported where they are used (App.__init__ / _start_proxy_go); the
# upstream-target parser at its validate site.
from .tooltips import Tooltip, NotebookTips, TreeviewTips
from . import winproxy
from . import notify
from . import antidebug
from . import portfree
from . import native as _nativeparser
from . import hotpath
from . import vpn as vpndetect
from .tray import TrayIcon

BG = "#0f1115"
PANEL = "#161a21"
ACCENT = "#4f8cff"
OK = "#3fb950"
WARN = "#d29922"
ERR = "#f85149"
FG = "#e6edf3"
MUTED = "#8b949e"
# accent hues for the COLOR-CODED log and tab selection. Every one of
# these is >= 4.5:1 on the panel/log background (DIM and TS were 2.5:1
# and 3.2:1: per-connection detail and timestamps were effectively
# unreadable on low-quality laptop panels).
INFO = "#8ab4f8"   # DoH / links
TEAL = "#79c7c5"   # resolved IPs
DIM = "#748196"    # per-connection bookkeeping (4.8:1)
TS = "#808ca2"     # timestamps (5.6:1)
OK_SOFT = "#7cf3a3" # breathing running pill
WARN_HI = "#ffd76a" # search-hit text
# the SAME soft teal in every pane, focused or not: Tk paints the
# unfocused selection with -inactiveselectbackground, and the old
# grey-blue made a copied line change colour the moment the pane
# lost focus (reported as "select blue on FAQ and others").
SELECT_BG = "#33604f"
SELECT_FG = "#ffffff"
# NO focus-ring colour: tab focus outlines were reported as a box around
# the label in every colour (Tk black, then ACCENT, then grey), so the
# notebook's focus element is removed from the tab layout and the search
# boxes keep one edge colour focused or not. There is deliberately no
# RING token any more - do not reintroduce a focus-only outline.
# button fills carry WHITE text: the raw OK/ERR text colors only reach
# 2.5:1 and 3.4:1 under white (unreadable Start/Stop labels on glossy
# laptop panels). These tones keep white >= 4.5:1 in both states.
BTN_OK = "#238636"
BTN_OK_HI = "#2b7a3b"
BTN_ERR = "#b62324"
BTN_ERR_HI = "#d13438"


def secure_dns_badge_text(st):
    """(text, colour) for the dashboard Secure-DNS badge.

    One function so the badge cannot drift from the status it claims to
    show. 'DoH active' is GREEN only after an ENCRYPTED answer actually
    happened: at startup on a DoH-blocking network (or when every lookup
    fell through to plaintext) the old branch printed 'DoH active' with
    zero DoH answers, which is the exact opposite of the truth.
    """
    st = st if isinstance(st, dict) else {}
    if not st.get("doh_enabled"):
        return "Secure DNS: off (plain DNS)", MUTED
    if st.get("degraded"):
        return ("Secure DNS: DoH unreachable — plaintext DNS serving "
                f"({int(st.get('plaintext_fallbacks') or 0)} lookup(s))"), WARN
    if not st.get("encrypted_answers"):
        # nothing encrypted has been answered yet: say so instead of
        # claiming health the resolver has not demonstrated
        return "Secure DNS: checking… (no DoH answer yet)", MUTED
    return "Secure DNS: DoH active", OK


# Set HOOKIP_AUTOSCROLL=1 to log every wheel gesture (axis, direction,
# fast, target) - the way to prove on a real screen WHICH pane a wheel
# over a label, a toolbar or the gap beside the text actually moved.
_AUTO_SCROLL_TRACE = os.environ.get("HOOKIP_AUTOSCROLL", "") not in ("", "0")


# WHO ANSWERED THE GESTURE: Tk runs the CLASS binding first and a widget
# binding can only stop it by returning "break", which this Tk (8.6)
# only honours on BETA widget paths - so the class binding itself is
# disarmed once per app instead (App._own_class_wheel) and duplicate
# handlers are prevented here: a widget the class already scrolled is
# in the claim set for this gesture.
_WHEEL_CLAIMED: set = set()
_WHEEL_CLAIM_EVENT: list = [None]


def _wheel_claim(event, widget):
    """True the FIRST time `widget` answers this exact event."""
    try:
        key = (id(event), str(widget))
    except (AttributeError, TypeError):
        key = (id(event), widget)
    if _WHEEL_CLAIM_EVENT[0] is not event:
        _WHEEL_CLAIM_EVENT[0] = event
        _WHEEL_CLAIMED.clear()
    if key in _WHEEL_CLAIMED:
        return False
    _WHEEL_CLAIMED.add(key)
    return True


def _auto_scroll_trace(message):
    """Debug trace for the wheel routing (only with HOOKIP_AUTOSCROLL=1)."""
    if _AUTO_SCROLL_TRACE:
        try:
            print(f"[autoscroll] {message}", flush=True)
        except Exception:      # noqa: BLE001 - a trace must never raise
            pass


def resource_path(name):
    """Locate a bundled data file (works frozen under PyInstaller and from source)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, name)


def _test_build():
    """True for the LOCAL TEST build (`packaging\\build_exe.bat test`).
    That build carries the ORANGE icon and a HookIP-Test_<arch>.exe name;
    the published GitHub build keeps the BLUE icon. Detecting via the exe
    name needs no config file to forget — the build script is the only
    thing that decides the variant, and the marker travels with the exe
    itself."""
    try:
        return "-test" in os.path.basename(sys.executable).lower()
    except Exception:      # noqa: BLE001 — cosmetic detection only
        return False


def _icon_asset():
    """The titlebar .ico for THIS build: orange hookip_test.ico for the
    test build, the blue hookip.ico for the published one."""
    return os.path.join("assets",
                        "hookip_test.ico" if _test_build() else "hookip.ico")


def _title_tag():
    """' · TEST' marker for the window/tray titles of the test build —
    the orange icon is easy to miss in a glance, the title is not."""
    return " · TEST" if _test_build() else ""


def _dl_stem(url):
    """Basename of a release-asset URL, minus the .sha256 suffix — used to
    pair an exe asset with ITS OWN checksum file. A mixed asset set
    (HookIP.exe + HookIP_x64.exe.sha256) must never pair an exe with a
    DIFFERENT file's checksum: the download would be good and then be
    deleted as a false mismatch."""
    name = str(url or "").rstrip("/").split("?")[0].split("/")[-1].lower()
    return name[:-len(".sha256")] if name.endswith(".sha256") else name


# UPDATE CHANNEL: a -dev build belongs to the dev release line. Its
# automatic check must never offer (and one-click install) a STABLE
# release over itself — that silently downgrades the running exe.
UPDATE_REPO = "justcamop555-pixel/HookIP-dev" \
    if __version__.endswith("-dev") else \
    "justcamop555-pixel/HookIP"


_TRUSTED_UPDATE_HOSTS = ("github.com", "githubusercontent.com")


def _trusted_update_url(u):
    """True only for an https URL on GitHub's own domains. Everything the
    updater fetches or opens comes out of a JSON API answer: a hostile or
    spoofed answer (or an https->http redirect planted on the path) must
    never steer the download to another host, a plain-http hop an
    attacker can rewrite (exe AND its checksum together), or a non-web
    scheme handed to the shell by webbrowser.open (file:, ms-*:, custom
    protocol handlers)."""
    try:
        from urllib.parse import urlsplit   # light; lazy like urllib
        p = urlsplit(str(u or "").strip())
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    if p.scheme != "https" or not host:
        return False
    return any(host == h or host.endswith("." + h)
               for h in _TRUSTED_UPDATE_HOSTS)


def _norm_proxy_override(value):
    """Semantic form of a WinINET bypass list.

    Windows (and helpers such as WinHTTP/group-policy refreshes) can
    rewrite the SAME list with different ORDER, CASE or duplicates.
    Comparing the raw string made those harmless rewrites look like an
    anti-tamper attack, re-applying the proxy and warning the user for
    nothing. This is the set the bypass list actually means.
    """
    out = set()
    for item in str(value or "").split(";"):
        item = item.strip().lower()
        if item:
            out.add(item)
    return frozenset(out)


def _pick_update_asset(assets, arch):
    """The release .exe that can actually RUN on this machine, or None.

    The API returns assets in arbitrary order. Picking the first .exe
    meant an ARM64 user could download the x64 build (or vice versa) and
    the relaunch died in the bootloader — the classic 'downloads the
    update but the new app will not start'. Never a TEST build either.
    Preference: the asset tagged for this architecture, then the
    canonical HookIP.exe, then any other trusted exe."""
    want = "arm64" if "arm" in str(arch or "").lower() else "x64"
    cands = []
    for a in assets or []:
        name = str(a.get("name", "")).lower()
        url = a.get("browser_download_url")
        if not name.endswith(".exe") or "test" in name:
            continue
        if not _trusted_update_url(url):
            continue
        if "arm64" in name and want != "arm64":
            continue
        if ("x64" in name or "amd64" in name or "x86_64" in name) \
                and want != "x64":
            continue
        cands.append((name, url))
    if not cands:
        return None

    def rank(item):
        name = item[0]
        if want in name:
            return 0
        if name == "hookip.exe":
            return 1
        return 2

    cands.sort(key=rank)
    return cands[0][1]

def _dir_writable(path):
    """Can THIS standard-user process create/replace files in `path`?
    A probe, not an assumption: an exe in Program Files is readable but
    not writable, and the same-name update swap can never work there.
    Best-effort; never raises."""
    try:
        probe = os.path.join(path, f".hookip_write_probe_{os.getpid()}")
        with open(probe, "w") as fh:
            fh.write("x")
        os.remove(probe)
        return True
    except OSError:
        return False

def _check_final_url(resp, what="update"):
    """After a fetch: the response must have ENDED on a trusted https
    URL (urllib silently follows https->http and cross-host redirects).
    Closes the response and raises OSError otherwise. Responses without
    a geturl() (test doubles) are not judged."""
    geturl = getattr(resp, "geturl", None)
    if not callable(geturl):
        return resp
    final = geturl()
    if final and not _trusted_update_url(final):
        try:
            resp.close()
        except Exception:      # noqa: BLE001
            pass
        raise OSError(f"{what}: redirected to an untrusted address "
                      "(not https on GitHub) — refused")
    return resp


def _open_release_page(url, repo):
    """webbrowser.open for the Releases page — only ever a trusted https
    GitHub URL; anything else falls back to the repo's own page."""
    import webbrowser
    webbrowser.open(url if _trusted_update_url(url)
                    else f"https://github.com/{repo}/releases")




def _windows_file_version(path):
    """The PE FileVersion string (x.y.z.w) or "" when unavailable."""
    try:
        import ctypes
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return ""
        ptr = ctypes.c_void_p()
        ln = ctypes.c_uint()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr),
                                  ctypes.byref(ln)):
            return ""
        if not ptr.value:
            return ""
        rawv = ctypes.string_at(ptr, min(int(ln.value), 64))
        if len(rawv) < 16:
            return ""
        if struct.unpack_from("<I", rawv, 0)[0] != 0xFEEF04BD:
            return ""
        ms, ls = struct.unpack_from("<II", rawv, 8)
        return (str(ms >> 16) + "." + str(ms & 0xFFFF) + "."
                + str(ls >> 16) + "." + str(ls & 0xFFFF))
    except Exception: # noqa: BLE001 — version check is best-effort
        return ""


_PE_ARCH = {0x8664: "x64", 0xAA64: "arm64", 0x014C: "x86",
            0x0200: "ia64"}


def _pe_machine(path):
    """IMAGE_FILE_HEADER.Machine of the downloaded PE, or None.

    0x8664 = AMD64, 0xAA64 = ARM64. The FILE-VERSION guard alone cannot
    stop an update built for the WRONG architecture: a good x64 exe with
    the right tag installed over an ARM64 build (or vice versa) dies in
    the bootloader. Read the PE header before allowing the install."""
    try:
        with open(str(path), "rb") as fh:
            hdr = fh.read(64)
            if len(hdr) < 64 or hdr[:2] != b"MZ":
                return None
            off = struct.unpack_from("<I", hdr, 0x3C)[0]
            if off < 64 or off > 16 * 1024 * 1024:
                return None
            fh.seek(off)
            pe = fh.read(6)
            if len(pe) < 6 or pe[:4] != b"PE\0\0":
                return None
            return struct.unpack_from("<H", pe, 4)[0]
    except (OSError, ValueError, struct.error):
        return None


def _pe_arch_ok(path, arch):
    """True when the PE matches this machine, None when it cannot tell."""
    mach = _pe_machine(path)
    if mach is None:
        return None
    want = "arm64" if "arm" in str(arch or "").lower() else "x64"
    return _PE_ARCH.get(mach) == want


def _version_quad(txt):
    """(a,b,c,d) for comparison; tolerant of 3- or 4-part tags."""
    try:
        parts = [int(p) for p in str(txt or "").strip().lstrip("vV")
                 .split("+", 1)[0].split("-", 1)[0].split(".")[:4]
                 if p.strip().isdigit()]
        while len(parts) < 4:
            parts.append(0)
        return tuple(parts)
    except Exception: # noqa: BLE001
        return (0, 0, 0, 0)

# Tk widgets that genuinely have no -state option but can end up in a
# generic control list (Frames wrap rows, Treeview/Canvas are read-only
# surfaces). Configuring them raised _tkinter.TclError: unknown option
# "-state" from scheduled callbacks — repeat log noise pointing at no
# actionable widget. Every state write goes through _set_state so an
# unsupported class is a quiet no-op.
_NO_STATE_CLASSES = frozenset((
    "Frame", "TFrame", "LabelFrame", "TLabelframe", "Canvas", "Treeview",
    "TTreeview", "Toplevel", "Tk", "PanedWindow", "TPanedwindow"))


def _schedule_diag(app, delay):
    """Compatibility shim: real apps have a single-flight scheduler;
    headless test doubles may only expose root.after."""
    fn = getattr(app, "_schedule_diag_pump", None)
    if fn is not None:
        fn(delay)
    else:
        app.root.after(delay, app._pump_diag)


def _set_state(widget, state, **kw):
    """Set -state when the widget supports it; return True on success."""
    try:
        cls = str(widget.winfo_class())
    except (tk.TclError, RuntimeError, AttributeError):
        # Duck-typed test/headless widgets may not expose winfo_class;
        # still attempt configure (their configure() usually accepts it).
        cls = ""
    if cls in _NO_STATE_CLASSES:
        return False
    try:
        widget.configure(state=state, **kw)
        return True
    except (tk.TclError, RuntimeError, AttributeError):
        return False


def _open_session_log(path):
    """Open a session .hlog WITH SHARING, so reading one never fails.

    THE BUG THIS FIXES: the app opens its log with Python's `open()`,
    whose CRT share mode on Windows (0x40 = FILE_SHARE_DELETE only)
    REFUSES any other reader - even the same user. "Open .hlog…" and any
    copy-out therefore hit `PermissionError: [Errno 13]`, the most
    confusing possible answer for the user's own file. This opens with
    FILE_SHARE_READ | WRITE | DELETE; when that is impossible the caller
    falls back to the classic open() and reports the real reason."""
    if os.name != "nt":
        return open(path, "r", encoding="utf-8", errors="replace")
    import ctypes
    import msvcrt
    k32 = ctypes.windll.kernel32
    k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                ctypes.c_uint32, ctypes.c_void_p,
                                ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_void_p]
    k32.CreateFileW.restype = ctypes.c_void_p
    GENERIC_READ = 0x80000000
    SHARE_ALL = 0x1 | 0x2 | 0x4
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    # use_last_error: ctypes.GET_LAST_ERROR is the ONLY reliable way to
    # read the error of a failing CreateFileW from Python (the plain
    # GetLastError() call goes through ctypes itself and can observe 0).
    _cfw = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    _cfw.argtypes = k32.CreateFileW.argtypes
    _cfw.restype = ctypes.c_void_p
    # MSIX VIRTUALIZATION: a packaged process can be denied on a path it is
    # allowed to write through a redirected view (the write is virtualized,
    # a later bare open is not). Asking for the SAME access the writer uses
    # (GENERIC_READ | GENERIC_WRITE) resolves the same view.
    GENERIC_RW = GENERIC_READ | 0x40000000
    h = None
    err = 0
    for access in (GENERIC_READ, GENERIC_RW):
        h = _cfw(os.fspath(path), access, SHARE_ALL, None,
                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
        if h and h != ctypes.c_void_p(-1).value:
            break
        err = int(ctypes.get_last_error()) or 0
        h = None
    if not h:
        # THE HONEST WINDOWS REASON: this used to raise a flat "could not
        # be opened" with no error code, so an ACL problem (ERROR_ACCESS_
        # DENIED) and a lock (ERROR_SHARING_VIOLATION) looked identical in
        # the log - and neither named a single thing the user could do.
        _diag = _describe_open_failure(path, err)
        raise OSError(err or 13, _diag)
        if err == 32:
            raise OSError(err, "the file is open in another program - "
                               "close it and try again")
        raise OSError(err or 13, f"this file could not be opened for "
                                 f"reading (Windows error {err or 13})")
    flags = os.O_RDONLY | os.O_BINARY
    fd = msvcrt.open_osfhandle(h, flags)
    return open(fd, "r", encoding="utf-8", errors="replace")


def _describe_open_failure(path, err):
    """A sentence that names the CAUSE of a refused open, not a guess.

    Called with the real Windows error code. Each branch states what was
    measured: an ACL with no ACEs, the default permission set, a lock, or
    a packaged-app redirection - the four situations that produce
    ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION on the app's own files.
    """
    try:
        import ctypes
        from . import dataguard
        has, n_aces = dataguard._dacl_has_aces(path)
    except Exception:      # noqa: BLE001 - diagnosis is best effort
        has, n_aces = None, 0
    path_txt = os.fspath(path)
    base = os.path.basename(path_txt)
    if err == 32:
        return (f"{base} is open in another program - close it and try "
                "again")
    if err == 5 and has is True and n_aces == 0:
        return (f"{base} has NO permissions entries at all (an empty ACL), "
                "so not even your own account may open it. HookIP repairs "
                "this on the next start; to do it now run "
                'icacls "%LOCALAPPDATA%\\HookIP" /reset /T')
    if err == 5 and has is False:
        return (f"{base} does not exist (or is not a file) - pick an "
                "existing session log")
    if err == 5:
        return (f"{base}: Windows denied access (error 5) even though the "
                "file's permissions allow your account - a packaged/MSIX "
                "install can redirect file paths, and a security tool can "
                "hold the file. Try a log from an older session, or copy "
                "HookIP.exe to a normal folder (for example the Desktop) "
                "and run it from there.")
    return (f"{base}: this file could not be opened for reading "
            f"(Windows error {err or 13})")

def _parse_sha_file(txt):
    """First token of a .sha256 release asset -> 64-hex lowercase, or None.
    An HTML error page (or any non-hex junk) is NOT a checksum."""
    parts = (txt or "").split()
    tok = parts[0].strip().lower() if parts else None
    if tok and re.fullmatch(r"[0-9a-f]{64}", tok):
        return tok
    return None


def _tag_checksum(repo, tag, fetch):
    """Fetch the .sha256 release asset for `tag` DIRECTLY from github.com
    (NOT API-rate-limited): a ~70-byte download that works even when the
    API returns 403. `fetch` is a caller-supplied (url, timeout) ->
    response callable so both the check-time (proxy→direct retry) and
    the download-time fetch policies apply unchanged.
    Returns (sha_hex, sha_url, exe_url) or None."""
    # LAZY import: urllib pulls http.client + email.parser (~40 ms) — the
    # update path runs at most once per 12 h, but module import used to
    # pay it on EVERY process start.
    import urllib.error
    base = f"https://github.com/{repo}/releases/download/{tag}"
    for sha_name in ("HookIP.exe.sha256", "HookIP_x64.exe.sha256"):
        try:
            with fetch(f"{base}/{sha_name}", 10) as r3:
                got = _parse_sha_file(r3.read(512).decode("utf-8", "replace"))
            if got:
                exe_url = f"{base}/{sha_name[:-len('.sha256')]}"
                return (got, f"{base}/{sha_name}", exe_url)
        except (OSError, urllib.error.URLError, ValueError):
            continue
    return None


def _sha_from_notes(txt):
    """Fallback checksum source: the release notes text the API already
    returned (github.com server side, not the asset CDN). Used only when
    it is unambiguous — exactly one 64-hex token, or one sitting next to
    the exe's name. None when nothing usable is there."""
    txt = str(txt or "")
    if not txt:
        return None
    hexes = re.findall(r"\b[0-9a-fA-F]{64}\b", txt)
    if len(hexes) == 1:
        return hexes[0].lower()
    for h in hexes:
        i = txt.find(h)
        if "HookIP.exe" in txt[max(0, i - 80):i + 80]:
            return h.lower()
    return None


def _big_head_status(result):
    """HTTP status code carried by the Big-cookie test's response line
    (0 when the line is not a parsed HTTP status — never treated as a
    pass). The row used to report OK for ANY parsed response, so a
    413 'header-line too large' from a network middlebox was presented
    as 'OK — huge cookie heads no longer truncate' and counted in the
    tunnel summary; only 2xx/3xx counts as passed now."""
    m = re.search(r"HTTP/[0-9.]+ (\d{3})", result or "")
    return int(m.group(1)) if m else 0


def _short_tunnel_host(h):
    """DISPLAY-ONLY shortening for the Diagnostics 'Last tunnels' row.
    The old h.split('.')[0] mangled two shapes in the wild report: an
    IP-literal host became its first octet ('140 …ms via smart') and a
    two-label name became an ambiguous fragment ('th …ms'). An IP
    literal is already short — kept whole; a name whose first label is
    too short to identify keeps its first TWO labels."""
    parts = (h or "").split(".")
    if len(parts) >= 4 and all(p.isdigit() for p in parts):
        return h
    if parts and len(parts[0]) < 3 and len(parts) > 1:
        return ".".join(parts[:2])
    return parts[0] if parts else h


def _site_in_log_line(line):
    """A clickable SITE name from a log line, for the Log tab's
    'Exclude this site (goes direct)' action. Finds a real-looking
    hostname (two labels, TLD last) — the failure lines lead with
    'host:port …', success lines name the host too; 127.0.0.1 / bare
    IPs / our own PAC URL are NOT sites. Returns the lowercase domain
    or None."""
    for m in re.finditer(
            r"\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
            r"(?:\.[a-z0-9-]+)+)(?::\d+)?\b",
            str(line or ""), re.IGNORECASE):
        cand = m.group(1).lower()
        if "hookip" in cand:                 # our own PAC URL / self refs
            continue
        if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", cand):
            continue                        # a bare IPv4 is not a site
        if cand.count(".") < 1:
            continue
        # reject pure number-stacks like '1.2.3' (version numbers) —
        # the last label must look like a TLD (letters only, 2+ chars)
        last = cand.rsplit(".", 1)[1]
        if len(last) < 2 or not last.isalpha():
            continue
        return cand
    return None


def _is_tld_wide(pattern):
    """True when an exclusion pattern excludes a whole NON-LOCAL top domain.

    "*.com" (or ".com") matches every .com site in both the PAC and the
    tunnel matcher: one typo away from "*.example.com", and it silently
    takes an entire TLD out of HookIP - unfragmented, with no per-site log
    line and nothing visible in the UI.

    BUT LOCAL, PRIVATE NAMES ARE THE POINT. '*.local' (mDNS/Bonjour) and
    '*.lan' (every home router) are SPECIAL-USE names (RFC 6761/6762) that
    never resolve on the public internet, so excluding them costs no
    fragmentation at all - they are shipped in DEFAULTS["excluded"] for
    exactly that reason. The check used to flag them, so EVERY fresh
    install logged two WARN lines at first Start, and because WARN is
    uploaded, every new user's first report was a complaint about a
    setting they never touched. Measured: 6 of 23 live reports were this.
    """
    pat = str(pattern or "").strip().lower().rstrip(".")
    if not pat:
        return False
    if pat.startswith("*."):
        rest = pat[2:]
    elif pat.startswith("."):
        rest = pat[1:]
    else:
        return False
    if not rest or "." in rest or len(rest) > 24:
        return False
    # RFC 6761/6762/8375 special-use names: local by definition, never
    # reachable from the internet, nothing to fragment. Excluding them is
    # correct behavior, not a misconfiguration.
    return rest not in _LOCAL_TLDS


# Special-use / local-only top labels. Deliberately a SHORT fixed list, not
# "any unregistered label": guessing from a TLD list would go stale, and the
# risk this warning exists for (".com", ".zip", a real public suffix) is all
# in the public space.
#
# 'arpa' is NOT in this list on purpose: it holds the reverse zones AND the
# public e164/SRV infrastructure, so "*.arpa" is still worth naming. Same
# reasoning for any label that has a real public use - keep the list to
# names that can never resolve from the internet.
_LOCAL_TLDS = frozenset({
    "local",        # RFC 6762 mDNS (Bonjour/AirPrint/Smart TV)
    "localdomain",  # RFC 6761
    "localhost",    # RFC 6761 - covered by the bare name too
    "lan",          # every home router's internal suffix
    "home",         # RFC 8375 neighbour; common LAN suffix
    "internal",     # common corporate split-DNS suffix
    "intranet",
    "corp",
    "private",
    "invalid",      # RFC 2606
    "test",         # RFC 2606
    "example",      # RFC 2606
    "onion",        # RFC 7686 - Tor, unreachable by DNS by design
})

def _cli_env_excluded(cfg):
    """User exclusions for the CLI NO_PROXY — NONE on a restricted network.

    THE TUNNEL, THE SYSTEM PROXY AND THE ENVIRONMENT MUST AGREE: with an
    upstream proxy configured, HookIP ignores exclusions for the tunnel
    (direct is blocked there) and applies the system proxy WITHOUT bypass
    entries. The CLI env kept the user's list in NO_PROXY regardless, so
    git/curl/pip — and any app that honours the environment — went DIRECT
    for exactly those hosts and failed while the browser worked.

    A module-level function, not a method: every caller (including the
    uninstall path and duck-typed test doubles) already has the cfg.
    """
    try:
        if str(getattr(cfg, "upstream_proxy", "") or "").strip():
            return None
    except Exception:      # noqa: BLE001 - a cosmetic decision
        return None
    return getattr(cfg, "excluded", None)

def _bypass_list_chars(patterns):
    """Approximate character count of the MANUAL ProxyOverride string
    that HookIP would write for these exclusions (the constant override
    entries + one entry per pattern). Pure and side-effect free so the
    Start warn and the Diagnostics row report the SAME number."""
    try:
        from .winproxy import LOCAL_PROXY_OVERRIDE, bypass_patterns
        return (len(LOCAL_PROXY_OVERRIDE)
                + sum(len(p) + 1 for p in bypass_patterns(patterns)))
    except Exception:
        return 0


# KNOWN WINDOWS SCALES: the layout is exercised at exactly these values
# (100/125/150). Anything else is a CUSTOM scale - still accepted, but the
# layout drops to the scroll/compact form above 150% instead of assuming a
# dashboard that fits. The old profile stored the scale and never used it.
STANDARD_UI_SCALES = (1.0, 1.25, 1.5)


def _scale_standard(scale):
    """True only for the three tested Windows scale steps."""
    try:
        s = float(scale)
    except (TypeError, ValueError):
        return False
    return any(abs(s - want) <= 0.001 for want in STANDARD_UI_SCALES)


def _display_profile(work_w=1280, work_h=720, scale=1.0, portable=False,
                     virt_x=0, virt_y=0, virt_w=0, virt_h=0,
                     work_x0=0, work_y0=0):
    """Pure display-sizing plan (also unit-tested). work_* are the
    logical pixels Tk will use: a 1920x1080 panel at 150% arrives as
    roughly 1280x680 of work area, not 1920x1080.

    Custom scales (e.g. 175%, 225%) are supported defensively: above
    150% the profile forces the compact scroll layout, because a normal
    dashboard's fixed ~640 px body plus header does not fit once Windows
    consumes that much of the work area. Bad/NaN scale values fall back
    to 100% instead of producing impossible geometry."""
    try:
        work_w = max(320, int(work_w))
        work_h = max(360, int(work_h))
        scale = float(scale)
        if not (scale > 0.0 and scale < 10.0):  # NaN also fails this test
            raise ValueError("bad scale")
        scale = min(3.0, max(0.5, scale))
    except (TypeError, ValueError, OverflowError):
        work_w, work_h, scale = 1280, 720, 1.0
        virt_x, virt_y, virt_w, virt_h = 0, 0, 1280, 720
        work_x0 = work_y0 = 0
    try:
        virt_x, virt_y = int(virt_x), int(virt_y)
        virt_w, virt_h = int(virt_w), int(virt_h)
    except (TypeError, ValueError, OverflowError):
        virt_x, virt_y, virt_w, virt_h = 0, 0, 0, 0
    try:
        work_x0, work_y0 = int(work_x0), int(work_y0)
    except (TypeError, ValueError, OverflowError):
        work_x0 = work_y0 = 0
    if virt_w < 80 or virt_h < 80:
        # no virtual-screen data (or non-Windows): the primary work area is
        # the only valid placement box
        virt_x, virt_y, virt_w, virt_h = 0, 0, work_w, work_h
    standard = _scale_standard(scale)
    min_w = min(720, max(320, work_w - 40))
    # Compact is driven by SPACE: 150%% on 4K is still tall;
    # 150%% on 1080p (or a short laptop) needs the scroll layout.
    # CUSTOM scales above 150% also use it: the untested geometry is
    # exactly where a fixed dashboard clipped its bottom controls.
    compact = work_h < 720 or (not standard and scale > 1.5)
    # A normal dashboard needs ~640 px + header; prevent a normal
    # window being resized into a clipped dashboard. Compact mode
    # has the scroll canvas and a smaller floor.
    min_h = min(540 if compact else 600, max(360, work_h - 40))
    default_w = min(820, max(min_w, work_w - 40))
    default_h = min(680, max(min_h, work_h - 60))
    # EXACT LAUNCH POSITION: the middle of the work area, with a 2 px
    # correction for the invisible resize/move border (a bordered window
    # is ~4 px WIDER than its client size, so a naive centring sits 2 px
    # left of centre and the title bar ends up in the taskbar's strip).
    tgt_x = work_x0 + max(0, (work_w - default_w) // 2) - _WIN_BORDER_X
    tgt_y = work_y0 + max(0, (work_h - default_h) // 2) - _WIN_BORDER_Y
    # pins the CENTRE, not a corner: those are the same on one monitor, but
    # with 125/150 % scaling, two monitors, and a taskbar here and not
    # there, the nearest-corner conversion is what put the window "not
    # quite" in the middle (measured ~10-30 px off). 0 px off by design.
    # `center` is the CLIENT CENTRE in Tk coordinates (what the launch
    # geometry pins); `pos` is the top-left corner Windows expects
    center = (tgt_x + default_w // 2, tgt_y + default_h // 2)
    pos = (tgt_x, tgt_y)
    launch = f"{default_w}x{default_h}{center[0]:+d}{center[1]:+d}"
    return {"work_w": work_w, "work_h": work_h, "scale": scale,
            "launch": launch, "center": center, "pos": pos,
            "scale_standard": standard, "standard_scale": standard,
            "portable": bool(portable), "compact": compact,
            "min_w": min_w, "min_h": min_h,
            "default_w": default_w, "default_h": default_h,
            "max_w": max(320, work_w - 20),
            "max_h": max(360, work_h - 40),
            "work_x": work_x0, "work_y": work_y0,
            "virt_x": virt_x, "virt_y": virt_y,
            "virt_w": virt_w, "virt_h": virt_h}


# client->window correction for an undecorated-but-resizable Tk window
_WIN_BORDER_X = 2
_WIN_BORDER_Y = 2


def _fit_window(plan, saved):
    """Saved SIZE clamped to this machine, positioned EXACTLY CENTRED.

    The last position the user left was replayed on every launch, so the
    window opened "somewhere random" - wherever it happened to be last
    time - and a stale position could even land it mostly off-screen.
    Every launch now opens centred in the work area of the monitor under
    the pointer. Only a legitimate size is reused; anything tiny,
    oversized or unparsable falls back to the default."""
    import re as _re

    if str(saved or "").strip().lower() == MAXED_GEOMETRY:
        # a maximized window is the whole work area (its own maximum)
        x = int(plan.get("work_x", 0))
        y = int(plan.get("work_y", 0))
        return (f"{int(plan['max_w'])}x{int(plan['max_h'])}"
                f"{x - _WIN_BORDER_X:+d}{y - _WIN_BORDER_Y:+d}")
    w, h = int(plan["default_w"]), int(plan["default_h"])
    # TWO separate signed groups: "[+-]\d+[+-]\d+" parses by luck ("+40+20"
    # leaves the sign in group 3), so "548155" (the pin, two coordinates
    # with no separator) was ACCEPTED and the window opened at x=+548155 -
    # i.e. off the right edge of the desktop.
    # (\d+[+-]\d+)? takes the sign INTO the coordinate groups ("1000x700
    # -40-20" and "1000x700-40-20" are the same position)
    m = _re.match(r"^([+-]?\d+)x([+-]?\d+)(?:([+-]\d+)([+-]\d+))?$",
                  str(saved or ""))
    if m:
        _w = int(m.group(1))
        _h = int(m.group(2))
        if plan["min_w"] <= _w <= plan["max_w"] and plan["min_h"] <= _h <= plan["max_h"]:
            w, h = _w, _h
    x = int(plan.get("work_x", 0)) + max(0, (plan["work_w"] - w) // 2)
    y = int(plan.get("work_y", 0)) + max(0, (plan["work_h"] - h) // 2)
    return f"{w}x{h}{x - _WIN_BORDER_X:+d}{y - _WIN_BORDER_Y:+d}"


MAXED_GEOMETRY = "maximized"


def _pruned_geometry(geo):
    """'WxH+x+y' -> 'WxH': keep the SIZE, drop the POSITION.

    The launch window is centred by policy, so a saved position would
    only be replayed as "somewhere random"; with mixed DPI scales an old
    820 px window on a 150 % monitor has a legitimately different client
    size, so the size is kept."""
    import re as _re

    if str(geo or "").strip().lower() == MAXED_GEOMETRY:
        return MAXED_GEOMETRY
    m = _re.match(r"^(\d+x\d+)([+-]\d+[+-]\d+)?$", str(geo or ""))
    return m.group(1) if m else ""


def _set_dpi_awareness():
    """Opt into PER_MONITOR_AWARE_V2 so the UI follows Windows scaling.

    Tk 8.6 already calls SetProcessDpiAwarenessContext(-4) once it has a
    window, but code that touches user32 BEFORE the window (our
    _display_metrics in __init__, a DPI change at runtime) must not run
    under the system-virtualised 96-DPI view. Best effort, never raises.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes
        user32 = ctypes.windll.user32
        fn = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if fn is None:
            return False
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
        return bool(fn(ctypes.c_void_p(-4)) or True)
    except Exception:       # noqa: BLE001 - cosmetic/DPI only
        return False


def _monitor_snapshot():
    """Every monitor: (handle, work rect, MONITORINFOF_PRIMARY).

    Used by the display watcher to tell "same work area on another monitor"
    from a real layout change, and to report WHAT changed. Never raises;
    returns [] when the API is unavailable."""
    out = []
    if os.name != "nt":
        return out
    try:
        import ctypes
        from ctypes import wintypes

        class _RECT(ctypes.Structure):
            _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                        ("right", wintypes.LONG), ("bottom", wintypes.LONG)]

        class _MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", _RECT),
                        ("rcWork", _RECT), ("dwFlags", wintypes.DWORD)]

        user32 = ctypes.windll.user32
        proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMONITOR,
                                       wintypes.HDC,
                                       ctypes.POINTER(_RECT),
                                       wintypes.LPARAM)

        def _cb(hmon, _hdc, _rect, _lp):
            mi = _MONITORINFO()
            mi.cbSize = ctypes.sizeof(_MONITORINFO)
            if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                out.append((int(hmon), (int(mi.rcWork.left),
                                        int(mi.rcWork.top),
                                        int(mi.rcWork.right),
                                        int(mi.rcWork.bottom)),
                            bool(mi.dwFlags & 1)))
            return True

        user32.EnumDisplayMonitors(None, None, proc_type(_cb), 0)
    except Exception:       # noqa: BLE001 - detection only
        return []
    return out


def _display_metrics(root=None):
    """Best-effort Windows display facts: work area, Windows scale
    (100/125/150...), laptop-vs-desktop. Never raises; falls back to
    a safe 1280x720 / 100% profile when the APIs are unavailable.
    """
    work_w, work_h, scale, portable = 0, 0, 1.0, False
    scale_ok = False
    virt_x = virt_y = 0
    virt_w = virt_h = 0
    # the work area's own origin: needed for an exact centring on a
    # monitor that is not at the virtual-desktop origin
    work_x0 = work_y0 = 0
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            class _RECT(ctypes.Structure):
                _fields_ = [("left", wintypes.LONG),
                            ("top", wintypes.LONG),
                            ("right", wintypes.LONG),
                            ("bottom", wintypes.LONG)]

            class _POINT(ctypes.Structure):
                _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

            class _POWER(ctypes.Structure):
                _fields_ = [("ACLineStatus", wintypes.BYTE),
                            ("BatteryFlag", wintypes.BYTE),
                            ("BatteryLifePercent", wintypes.BYTE),
                            ("Reserved1", wintypes.BYTE),
                            ("BatteryLifeTime", wintypes.DWORD),
                            ("BatteryFullLifeTime", wintypes.DWORD)]

            class _MONITORINFO(ctypes.Structure):
                _fields_ = [("cbSize", wintypes.DWORD),
                            ("rcMonitor", _RECT),
                            ("rcWork", _RECT),
                            ("dwFlags", wintypes.DWORD)]

            user32 = ctypes.windll.user32
            rect = _RECT()
            # Pick the monitor under the pointer (where the user is
            # launching / looking), then fall back to the primary. The
            # old fixed point (0,0) selected the monitor at the virtual
            # desktop ORIGIN, which can be a secondary monitor placed
            # left/above primary, and SPI_GETWORKAREA is only primary.
            hmon = None
            try:
                cur = _POINT()
                if user32.GetCursorPos(ctypes.byref(cur)):
                    hmon = user32.MonitorFromPoint(cur, 2)  # NEAREST
            except Exception:
                hmon = None
            if not hmon:
                try:
                    hmon = user32.MonitorFromPoint(_POINT(0, 0), 1)  # PRIMARY
                except Exception:
                    hmon = None
            if hmon:
                mi = _MONITORINFO()
                mi.cbSize = ctypes.sizeof(_MONITORINFO)
                try:
                    if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                        rect = mi.rcWork
                except Exception:
                    pass
            if not (rect.right > rect.left and rect.bottom > rect.top):
                try:
                    if user32.SystemParametersInfoW(
                            48, 0, ctypes.byref(rect), 0):
                        pass
                except Exception:
                    pass
                work_x0 = int(rect.left)
                work_y0 = int(rect.top)
            work_w = int(rect.right - rect.left)
            work_h = int(rect.bottom - rect.top)
            work_x0 = int(rect.left)
            work_y0 = int(rect.top)
            try:
                # SM_XVIRTUALSCREEN/SM_YVIRTUALSCREEN/SM_CXVIRTUALSCREEN/
                # SM_CYVIRTUALSCREEN: the whole multi-monitor desktop. A
                # secondary monitor LEFT of primary has negative x; the
                # primary-only box rejected its saved position.
                virt_x = int(user32.GetSystemMetrics(76))
                virt_y = int(user32.GetSystemMetrics(77))
                virt_w = int(user32.GetSystemMetrics(78))
                virt_h = int(user32.GetSystemMetrics(79))
            except Exception: # noqa: BLE001 — fallback below
                virt_x = virt_y = 0
                virt_w = virt_h = 0
            try:
                shcore = ctypes.windll.shcore
                if hmon is None:
                    hmon = user32.MonitorFromPoint(_POINT(0, 0), 1)
                factor = ctypes.c_int(100)
                if shcore.GetScaleFactorForMonitor(
                        hmon, ctypes.byref(factor)) == 0:
                    # WEAK SPOT FIXED: this API answers 100 for every
                    # monitor under a PER-MONITOR-DPI-AWARE process (it
                    # reports the "recommended" value only for unaware
                    # callers). Trust it only when it is NOT the 100 %
                    # default; otherwise ask the window/system DPI, which
                    # is exact. The old order stored 1.0 on every 150 %
                    # laptop and the window reopened clipped.
                    if factor.value and factor.value != 100:
                        scale = max(1.0, factor.value / 100.0)
                        scale_ok = True
            except Exception:
                pass
            if not scale_ok:
                # SHCORE can be absent/blocked (older Windows, some
                # remote sessions). GetDpiForWindow is the honest
                # fallback; without it we would silently run a 150%
                # layout at 100% and clip the dashboard.
                try:
                    hwnd = (int(root.winfo_id()) if root is not None else 0)
                    if hwnd:
                        dpi = int(user32.GetDpiForWindow(hwnd))
                        if dpi > 0:
                            scale = max(1.0, dpi / 96.0)
                            scale_ok = True
                    if not scale_ok:
                        dpi = int(user32.GetDpiForSystem())
                        if dpi > 0:
                            scale = max(1.0, dpi / 96.0)
                            scale_ok = True
                except Exception:
                    pass
            if not scale_ok:
                # LAST resort: the display adapter's LOGPIXELSX, which
                # follows the classic Windows "scale and layout" setting on
                # every build (and is never 0).
                try:
                    gdi32 = ctypes.windll.gdi32
                    hdc = user32.GetDC(0)
                    if hdc:
                        try:
                            dpi = int(gdi32.GetDeviceCaps(hdc, 88))
                        finally:
                            user32.ReleaseDC(0, hdc)
                        if dpi > 0:
                            scale = max(1.0, dpi / 96.0)
                            scale_ok = True
                except Exception:
                    pass
            try:
                power = _POWER()
                ctypes.windll.kernel32.GetSystemPowerStatus(
                    ctypes.byref(power))
                portable = power.BatteryFlag not in (128, 255)
            except Exception:
                pass
        except Exception:
            pass
    if work_w < 320 or work_h < 360:
        try:
            work_w = max(320, int(root.winfo_screenwidth())) if root else 1280
            work_h = max(360, int(root.winfo_screenheight())) if root else 720
        except Exception:
            work_w, work_h = 1280, 720
    return _display_profile(work_w, work_h, scale, portable,
                            virt_x, virt_y, virt_w, virt_h,
                            work_x0, work_y0)


class App:
    # THE WHEEL FOLLOWS THE CLICKED PANE: set by the wheel handler to
    # whatever pane the pointer is over, so a wheel over a toolbar or a
    # label right after a click still scrolls the long page you clicked
    # into. A class attribute: a test builds the helpers with no window.
    _focus_pane = None

    # lazy-tab holder frames (created in _build, typed for pyright: the
    # builders run later than the assignment pyright can see)
    _logf_holder: ttk.Frame
    _setf_holder: ttk.Frame
    _diagf_holder: ttk.Frame
    _faqf_holder: ttk.Frame

    # lazy-tab defaults: the diag tab builds on first open, but the diag
    # pump starts at 200 ms unconditionally and _diag_result()es flow in
    # from ANY worker at any time — buttons/results/running must exist
    # from the first tick (they used to be created only in the tab
    # builder). The QUEUE and its LOCK are created per-instance in
    # __init__ below: a lock can never be a shared class default. The
    # builder REASSIGNS them (never mutates the __init__ ones), which is
    # safe — the tab builds before any worker is started.
    _diag_buttons: list = []
    _diag_results: list = []
    _diag_running: bool = False
    # last canvas size the sparkline was drawn for (idle Configure guard)
    _spark_size: tuple[int, int] | None = None
    # dirty flags: a skipped/deferred render is re-applied by the idle
    # repaint, so no skipped frame can stay stale when the gesture ends
    # width the error-report status text was last wrapped for (None =
    # never): re-wrapping a long label on an unchanged width is a
    # full re-layout of it.
    _diag_wrap_w: "int | None" = None
    _dash_dirty: bool = False
    _log_dirty: bool = False

    def __init__(self, root: tk.Tk, splash=None):
        self.root = root
        # optional launch splash (hookip/splash.py): repainted between the
        # startup stages so the ASCII art is live, not a frozen first frame
        self._splash = splash
        # diag pump machinery BEFORE anything schedules a pump tick: the
        # pump starts at 200 ms, the Diagnostics tab builds lazily — on
        # a fresh launch every tick used to raise AttributeError
        # ('no attribute _diag_lock', 5/s in the log)
        self._diag_queue = []
        self._diag_lock = threading.Lock()
        saved = Config.load()
        # "Remember settings" unchecked → start from defaults (settings were forgotten)
        self.cfg = saved if saved.remember else Config()
        if self.cfg is not saved:
            # THE ERROR-REPORT ANSWER IS NOT A PREFERENCE. "Remember
            # settings" is about the proxy configuration; forgetting it must
            # not throw away a privacy decision the user already made - that
            # was the "145 waiting, still waiting" report: the app started
            # with diag_consent=False, never opened the queue, silently
            # dropped every WARN/ERROR, and asked the card again every
            # launch. Carried over explicitly, so a user who said NO is
            # still never asked twice.
            for k in ("diag_consent", "diag_consent_asked", "diag_install_id",
                      "diag_autosend", "diag_told_blocked"):
                if hasattr(saved, k):
                    setattr(self.cfg, k, getattr(saved, k))
        # the load-state flags must survive the swap to defaults: the
        # quarantine/degraded notices below read them, and with 'Remember
        # settings' off they used to vanish (defaults had no idea a bad
        # file had just been moved aside)
        self.cfg.quarantine_path = getattr(saved, "quarantine_path", None)
        self.cfg.degraded = getattr(saved, "degraded", False)
        self.cfg.quarantined = getattr(saved, "quarantined", False)
        # preserve the save-block on the defaults swap too
        self.cfg.save_blocked = getattr(saved, "save_blocked", False)
        self.cfg.recovered_from_backup = getattr(
            saved, "recovered_from_backup", False)
        self.log = Log()
        self.log.verbose = self.cfg.verbose
        # session log file (mirrors everything; helps bug reports)
        from .config import APP_DIR
        self._log_dir = os.path.join(APP_DIR, "logs")
        # keep=60 is a hard SAFETY cap (runaway count of files), not the
        # privacy control — that is retention by AGE
        # (Config.log_retention_days, default 14 days)
        # 0 (keep forever) gets a much higher runaway-count ceiling:
        # the old fixed 60 silently deleted logs the user asked to keep
        _retention_days = int(getattr(self.cfg, "log_retention_days", 14) or 0)
        Log.prune_session_files(self._log_dir,
                                 keep=2000 if not _retention_days else 200)
        # data-theft guard: encrypt legacy plaintext logs from older
        # versions (synchronously — migration must finish before the
        # logger opens any .hlog file, or lines appended in between
        # would be lost), then harden the folder's ACLs in the
        # background (best-effort)
        try:
            from . import dataguard as _dg
            _conv, _tot = _dg.migrate_plaintext_logs(self._log_dir)
            if _conv:
                self.log.ok(f"Data guard: encrypted {_conv} older plaintext "
                            f"log file(s) — browsing history is now stored "
                            f"encrypted.")
            del _conv, _tot
            # settings still on the legacy static entropy? one save fixes it.
            # SYNCHRONOUS here (before any other thread can save) instead of
            # from the background bootstrap — a settings save collides with
            # the main thread's own saves.
            try:
                if (self.cfg.remember
                        and _dg.settings_needs_entropy_upgrade(SETTINGS_PATH)):
                    if self._cfg_save("entropy upgrade"):
                        self.log.ok("Data guard: settings re-encrypted with "
                                    "the per-install key.")
            except OSError:
                pass
            # one-time: re-encrypt lines still written with the legacy
            # static entropy (public in the old source) under the
            # per-install key. NOT synchronous: it re-encrypts EVERY
            # legacy line with one DPAPI call each, which blocked the
            # window for up to MINUTES on a first run with months of old
            # logs. It runs on the background guard thread instead,
            # EXCLUDING this session's .hlog (the logger appends to it —
            # the per-file atomic rewrite must not race those appends).
        except Exception:
            pass
        self._log_file = os.path.join(self._log_dir, time.strftime("hookip_%Y%m%d_%H%M%S.hlog"))
        self.log.attach_file(self._log_file)
        # OPT-IN DIAGNOSTICS: the queue opens ONLY when the user has already
        # granted consent (diagctl.DiagController.start() checks it, so a
        # declined machine holds no queue and writes no diagnostic file).
        # The log hook is subscribed unconditionally - on_log() is a fast
        # return while there is no consent, and subscribing later would
        # miss every line logged before the user answers the card.
        try:
            from .diagctl import DiagController
            self.diag = DiagController(self.cfg, self._log_dir, self.log)
            self.diag.start()
            self.log.subscribe(self.diag.on_log)
        except Exception as _diag_exc:      # noqa: BLE001
            self.diag = None
            self.log.debug(f"diagnostics controller unavailable: {_diag_exc}")
        self._splash_settle(
            "log  -  session file attached  -  encryption on")
        # start the guard AFTER _log_file exists: the retention purge uses
        # it as the never-delete name — a race here would make keep="" for
        # a moment (harmless today: a fresh session log always has a fresh
        # mtime, but the dependency should not be implicit)
        try:
            import threading as _th
            _th.Thread(target=self._startup_dataguard, daemon=True).start()
        except Exception:
            pass
        # NATIVE HELPER SELF-CHECK: verify HookIPNative.dll before the
        # first connection (a blocked/quarantined/stale DLL otherwise
        # silently costs every handshake and reads as 'HookIP is slow').
        self._verify_native_helper()
        self._splash_settle(
            "native  -  C++ splitter attached  -  self-check ok")
        if getattr(self.log, "file_error", None):
            self.log.warn("Session log file could NOT be created — this "
                          "session is memory-only. Check disk space and "
                          f"permissions for {self._log_dir}.")
        self.log.ok(f"HookIP v{__version__} started — session log: "
                    f"{os.path.basename(self._log_file)}")
        try:
            marker = os.path.join(APP_DIR, "last_crash.txt")
            if os.path.isfile(marker):
                with open(marker, encoding="utf-8") as fh:
                    raw = fh.read()
                # current format: encrypted (HKCFG1); a legacy plaintext
                # marker (pre-hardening) is honored once
                if raw.startswith("HKCFG1:"):
                    from . import dataguard
                    plain = dataguard.decrypt_bytes(raw)
                    raw = plain.decode("utf-8") if plain is not None else ""
                reason, ts = (raw.strip().split("\t", 1) + [""])[0:2]
                try:
                    os.remove(marker)
                except OSError:
                    pass
                if reason or ts:
                    self.log.warn(f"Last session ended unexpectedly "
                                  f"({reason or 'crash'}) at {ts} — crash "
                                  "protection restored your internet. This "
                                  "session is a fresh start.")
                # AUTO LOCAL COLLECTION (never uploaded): a redacted INFO+
                # bundle written next to the logs so a crash is diagnosable
                # even when the user never opens Diagnostics. The MARKER is
                # passed in - "when and why did the last session die" is
                # exactly what a bundle exists to answer, and it cannot be
                # read back once the file is removed.
                try:
                    from . import diagbundle as _db
                    _extra = []
                    if reason or ts:
                        _extra.append(("previous session ended",
                                       f"reason: {reason or 'crash'}\n"
                                       f"when:   {ts or 'unknown'}\n"))
                    _prev = self._previous_session_tail()
                    if _prev:
                        _extra.append(("previous session log (tail)", _prev))
                    _db.auto_collect(self.log, self.cfg, os.path.join(
                        os.path.dirname(self._log_dir), "reports"),
                        extra_logs=_extra)
                except Exception: # noqa: BLE001 — must never block startup
                    pass
        except OSError:
            pass
        self._hook_exception_logging()
        from .proxy import Stats   # deferred import (exe load speed)
        self.stats = Stats()
        self.pac_token = self.cfg.pac_token or secrets.token_hex(8)
        if self.cfg.pac_token != self.pac_token:
            self.cfg.pac_token = self.pac_token
            # persist the token only when the user wants settings kept —
            # with 'Remember' off the file is deleted at Start anyway, and
            # writing it here recreated data the user asked not to keep
            if self.cfg.remember:
                self._cfg_save("PAC token bootstrap")
        if getattr(self.cfg, "degraded", False):
            # transient registry failure: this session cannot read the
            # per-install key — settings were left untouched and saves
            # are refused. Say it ONCE, loudly.
            self.log.warn(
                "The settings encryption key could not be read this "
                "session (the registry was temporarily unavailable) — "
                "your settings were left untouched and saving is paused "
                "for this session. A restart is recommended.")
        if getattr(self.cfg, "recovered_from_backup", False):
            self.log.warn(
                "settings.json was missing or unreadable — your settings "
                "were recovered from the encrypted secondary copy "
                "(settings.json.bak). HookIP will write the primary file "
                "again on the next save.")
        if getattr(self.cfg, "save_blocked", False):
            self.log.warn(
                "Settings file is unreadable and could not be moved aside "
                "(locked or permission denied). Defaults are active for "
                "this session, but saving is PAUSED so the original "
                "settings file is never overwritten. Close any tool "
                "holding the file, then restart HookIP.")
        if getattr(self.cfg, "quarantined", False):
            # the encrypted settings could not be decrypted (corrupt blob,
            # another Windows account, or a lost per-install key): defaults
            # are active and the ORIGINALS are safe at the quarantine path
            # — say so instead of silently showing an empty site list
            qpath = (getattr(self.cfg, "quarantine_path", None)
                     or (SETTINGS_PATH + ".bad"))
            qname = os.path.basename(qpath)
            self.log.warn(
                "Settings file could not be decrypted — starting with "
                "defaults. Your previous settings are kept untouched at "
                f"{qpath} and can be recovered after fixing "
                "the cause (e.g. restore the file from the same Windows "
                "account that created it).")
            try:
                notify.notify(
                    "HookIP — settings need attention",
                    "settings.json could not be decrypted; defaults are "
                    f"active. The original file was kept as {qname}.",
                    timeout_s=30)
            except Exception:
                pass
        self.proxy = None
        self._live_port = None          # the port the proxy actually bound
        self.running = False
        self.watchdog = winproxy.Watchdog()
        # FORCED-STOP CHANNEL: the watchdog sets this event when it had to
        # restore the internet because the UI stopped answering. A watcher
        # thread (not the UI thread) waits on it, so a stalled mainloop is
        # exactly the case that still gets the stop once it thaws.
        self._forced_stop_handle = winproxy.create_forced_stop_event(os.getpid())
        if self._forced_stop_handle:
            try:
                threading.Thread(target=self._watch_forced_stop, daemon=True,
                                 name="hookip-forcedstop").start()
            except Exception:      # noqa: BLE001 - the socket path still works
                self._forced_stop_handle = None

        root.title(f"{APP_NAME} v{__version__}"
                   + (f" · build {__build_id__}" if __build_id__ else "")
                   + _title_tag())
        # PER-MONITOR DPI AWARENESS FIRST: Tk opts into system-DPI-v2, so
        # every rect this process reads (GetSystemMetrics, MonitorFromPoint,
        # GetMonitorInfoW) is already in PHYSICAL pixels. Declaring the
        # monitor-v2 context makes the UI crisp on 125/150/200% and keeps
        # the rectangles comparable with what the scale APIs report.
        # Best-effort: an unsupported combination keeps Tk's default.
        _set_dpi_awareness()
        # DISPLAY PROFILE: detect this machine's WORK AREA and Windows
        # scale BEFORE choosing a size. A geometry saved on a 100%
        # desktop used to reopen taller than a 150%-scaled laptop
        # screen; the minimum then forced the window off the bottom.
        self._display = _display_metrics(root)
        root.minsize(self._display["min_w"], self._display["min_h"])
        # RUNTIME DISPLAY WATCH: Windows can change the scale (Settings
        # > Display) or move the window to a different-resolution monitor
        # AFTER launch. The startup profile alone left the old minsize and
        # could place a window partly off the new work area. Poll a cheap
        # signature and adapt.
        self._display_sig = self._display_signature(self._display)
        self._monitor_count = len(_monitor_snapshot()) or None
        try:
            root.after(2500, self._display_watch)
            self._gap_watch_at = time.monotonic()   # sleep-gap probe runs
                                                    # inside _display_watch
        except (tk.TclError, RuntimeError):
            pass
        root.geometry(self._restore_geometry())   # or the default
        root.configure(bg=BG)
        # ICON AFTER THE FIRST PAINT: parsing the multi-size .ico on the
        # startup path cost ~30 ms before the window could be shown. The
        # title/taskbar icon is cosmetic; apply it once the UI is up.
        def _late_icon():
            try:
                root.iconbitmap(resource_path(_icon_asset()))
            except (tk.TclError, OSError):
                try:
                    self._apply_native_icon()
                except Exception:    # noqa: BLE001 - cosmetic only
                    pass
        try:
            root.after(120, _late_icon)
        except (tk.TclError, RuntimeError):
            _late_icon()
        self._style()
        self._dash_ready = False
        self._top_cache = None
        self._build()
        self._splash_settle(
            "ui  -  building the window  -  tabs, dashboard, table")
        self._fade_in()
        self._lock_window_style()
        # a remembered MAXIMIZED window (only while fullscreen is allowed)
        try:
            self.root.after(60, self._apply_fullscreen_pref)
        except (tk.TclError, RuntimeError):
            self._apply_fullscreen_pref()
        self._recover_stale_proxy()
        # ---- View menu: the window commands nobody could reach ----------
        # "Enable/Disable fullscreen" is the user-facing switch; these are
        # the same actions (F11, Maximize, Restore) available without
        # hunting through Settings, plus a way back to the default size.
        try:
            self._build_view_menu()
        except (tk.TclError, AttributeError, RuntimeError):
            pass
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_request)
        # thread-safe UI event queue: background threads NEVER call tk
        self._ui_queue = queue.Queue()
        self._closing = threading.Event()
        self._pump_tick_after = None
        # FIT THE HEADER AGAIN ONCE THE WINDOW IS REAL: the frame's first
        # <Configure> can arrive at a placeholder width, so the measured
        # fit kept the full label + port badge on a window too narrow for
        # them (measured: the cluster's right edge at 504 of an 820 px
        # window - the pills ran under Start/Stop).
        # AFTER IDs ARE TRACKED, not just scheduled: a callback that
        # fires after its window is gone raises TclError inside Tk's own
        # handler ("invalid command name ...") and never reaches Python,
        # so the id is cancelled on close instead of trying to catch it.
        try:
            self._after_ids = []
            self._after_ids.append(
                self.root.after(60, self._reflow_header_when_mapped))
            self._after_ids.append(
                self.root.after(120, self._center_on_pointer_monitor))
            # ASK ONCE, AFTER THE WINDOW EXISTS: the card is a Toplevel, so
            # showing it before the main window is mapped (or before
            # _center_on_pointer_monitor has moved it to the right monitor)
            # put it on the wrong screen. 1200 ms also lets the splash
            # settle and the first dashboard pass finish, so the card never
            # competes with startup work.
            self._after_ids.append(
                self.root.after(1200, self._maybe_ask_diag_consent))
        except (tk.TclError, RuntimeError):
            pass
        # MAIN-THREAD STALL WATCHDOG (diagnostic only): when the UI thread
        # stops running its heartbeat, a background thread writes the
        # BLOCKED STACK to the session log, so a "Not responding" drag can
        # be fixed from data instead of a description. Never changes
        # behavior, never touches Tk from the worker.
        self._safe_reported: set = set()
        self._anim_until = 0.0     # launch fade/bloom owns the UI briefly
        self._debug_blocked = False  # definitive debugger latched: no proxy
        self._dash_after = None     # the ONE dashboard timer (claims below)
        self._dash_streak = 0       # 1-pass frames in a row (half cadence)
        self._anim_followup = None
        self._ui_tid = threading.get_ident()
        self._ui_beat = time.monotonic()
        self._ui_stall = False
        try:
            threading.Thread(target=self._ui_stall_loop,
                             name="hookip-ui-stall-watch",
                             daemon=True).start()
        except (RuntimeError, tk.TclError):
            pass
        # NO HEARTBEAT TIMER: the beats are stamped by the 40 ms pre-draw
        # pass (see _ui_beat / _dash_schedule) - one chain, not two.
        # User-facing protocol so clicking a toast brings HookIP up.
        # Registry setup is off the launch path: the first toast cannot be
        # clicked before the window is interactive anyway.
        try:
            threading.Thread(target=notify.ensure_protocol, daemon=True,
                             name="hookip-protocol").start()
        except Exception:   # noqa: BLE001 — cosmetic registration only
            pass
        # location watch: moving between Wi-Fi/Ethernet/hotspots resets
        # the per-host strategy/DPI/DNS state (started AFTER the first
        # signature read; the thread's first comparison uses it)
        self._net_sig = ""
        try:
            self._start_network_watch()
        except Exception as exc:        # noqa: BLE001 — never blocks startup
            self.log.debug(f"network watch not started: "
                           f"{type(exc).__name__}: {exc}")
        # system tray (X button hides to tray; minimize stays a normal
        # minimize — hiding on minimize made double taskbar clicks "lose"
        # the window, which is why there is no <Unmap> binding)
        self.tray = TrayIcon(f"{APP_NAME}{_title_tag()} — stopped")
        self.tray.start()
        # the tray queue is drained UNCONDITIONALLY by the shared 150 ms
        # _pump_tick (no availability gate, no chain of its own): a first
        # add failure used to leave available=False with no pump running,
        # and the TaskbarCreated recovery then re-added an icon whose
        # clicks queued events nobody drained
        self._pump_tick()
        if not self.tray.available:
            self.log.debug("System tray unavailable — window-only mode.")
        # Windows session end (logoff / shutdown / restart): catch the
        # WM_QUERYENDSESSION/WM_ENDSESSION broadcasts Tk can never see and
        # run the real close path — a proxy left engaged through a reboot
        # leaves the machine pointing at a dead 127.0.0.1:<port>
        self._close_done = False
        self._end_watch = None
        try:
            self._end_watch = winproxy.SessionEndWatcher(
                lambda: self._ui_queue.put(("session_end", ())),
                lambda: self._ui_queue.put(("suspend", ())),
                lambda: self._ui_queue.put(("resume", ())),
                lambda gap: self._ui_queue.put(("resume", ("timer", gap))))
            if self._end_watch.start():
                # VISIBLE, not debug-only: this is a safety layer (shutdown
                # and logoff restore the proxy) — the user should know it
                # is armed, and KNOW when it is not
                self.log.ok("Shutdown + sleep safety armed — logoff, "
                            "reboot, shutdown and laptop-lid sleep restore "
                            "the proxy.")
            else:
                self._end_watch = None
                self.log.warn("Session-end watcher unavailable — shutdown "
                              "and logoff restore falls back to the "
                              "RunOnce crash-cleanup entry only.")
        except Exception as exc:            # noqa: BLE001 — never blocks startup
            self._end_watch = None
            self.log.debug(f"session-end watcher not started: "
                           f"{type(exc).__name__}: {exc}")
        # updates are MANUAL-ONLY: no startup check, no 12 h/30 min timers.
        # The user said 'i never ask for update' — HookIP must never touch
        # the update machinery uninvited (the old auto-check produced
        # 'update available' toasts and, when a download was in flight,
        # 'update download failed' toasts the user never asked for). The
        # Settings → Updates button and the tray item stay.
        self._log_pos = 0  # kept for compatibility; pump now uses drain()
        self._sync_autostart_on_launch()
        # self-heal a crash leftover: env entries written by a previous
        # session that died before any cleanup. Only HookIP's own values
        # (env.json record / exact 127.0.0.1:<port> form) are removed —
        # a foreign HTTP_PROXY survives every path.
        try:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=_cli_env_excluded(self.cfg))
            if cleared:
                self.log.ok("Cleared stale CLI-tool environment entries from "
                            "a previous session (" + detail + ").")
            else:
                self._env_clear_result(cleared, detail, "startup heal")
        except Exception as exc:   # noqa: BLE001 — heal must never kill startup
            self.log.warn("CLI-tool environment heal failed: "
                          f"{type(exc).__name__}: {exc}")
        # the log pump starts with the LOG TAB (400 ms): the pump needs
        # self.log_text to exist (it renders into it); before that the
        # entries buffer in Log._buf and render on the first tick after
        # the log wakes the pump: a stopped app no longer polls an empty
        # queue four times a second (see _pump_log's sleep gate)
        def _log_wake():
            # a write from INSIDE the pump (its own warnings) must not
            # schedule another pass on top of the one already running
            if getattr(self, "_log_pump_inflight", False):
                return
            # WORKER THREADS ONLY RAISE A FLAG: arming a Tk timer off the
            # main thread is not safe. The shared tick (<= 500 ms) reads it
            # and schedules the pump from the UI thread.
            if threading.current_thread() is not threading.main_thread():
                self._log_wake_flag = True
                return
            # ONE WAKE PER BURST: a proxy writes every few hundred ms, and a
            # wake per line pushed the pump timer back to "now" forever, so
            # the idle sleep never even started. A single pass is enough -
            # it drains everything queued at that moment (the body batches
            # what it finds, and the pump re-arms itself).
            if getattr(self, "_log_wake_pending", False):
                return
            self._log_wake_pending = True
            self._schedule_log_pump(0)
        try:
            self.log.on_write = _log_wake
        except AttributeError:
            pass        # (the poll used to be its own 250 ms chain: _pump_tick drives it)
        self._schedule_log_pump(400)
        # the pump's chain is self-scheduled, so ONE lost timer (an
        # exception before the re-arm, a cancel, a slice whose callback
        # never ran) freezes the log for the whole session. The shared
        # _pump_tick polls the timestamp and resurrects it (one timer
        # fewer: the old independent 250 ms poll measured here 4/s).
        self._log_pump_last = 0.0      # no baseline until the first pass
        try:
            from .perf import profile as _p
            self._dash_schedule(_p().dash_interval_ms)
        except Exception:
            self._dash_schedule(500)
        self._watch_activation()
        self.log.info(f"{APP_NAME} {__version__} ready. Press Start to turn the proxy on.")
        try:
            from .perf import profile
            self.log.debug(f"Performance profile: {profile().describe()}")
        except Exception:
            pass

    def _verify_native_helper(self):
        """One-shot native verification with an honest, actionable line.

        Only a genuinely broken install warns: a missing DLL on a non-x64
        or source build is normal and stays debug-level. Never raises."""
        try:
            report = _nativeparser.selfcheck()
        except Exception as exc:      # noqa: BLE001 - diagnostics only
            try:
                self.log.debug("Native self-check skipped: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:         # noqa: BLE001
                pass
            return
        self._native_report = report
        state = str(report.get("state") or "")
        try:
            if report.get("ok"):
                detail = (" | " + str(report["detail"])
                          if report.get("detail") else "")
                self.log.debug("Native helper verified: "
                               + os.path.basename(str(report.get("found")
                                                  or "")) + detail)
                return
            if state in ("disabled", "missing"):
                self.log.debug("Native helper not in use (" + state
                               + ") - the Python parser is active.")
                return
            if state == "refused":
                # the runtime breaker retired it (the proxy already
                # announced it once): NOT tampering, so no ANTI-TAMPER
                # framing and no toast storm.
                self.log.warn(str(report.get("message")
                                  or "Native helper retired - the Python "
                                     "parser is active."))
                return
            self.log.warn("ANTI-TAMPER: " + str(report.get("message") or "")
                          + " HookIP keeps working on the Python parser "
                            "until then.")
            notify.notify("HookIP — native helper problem",
                          str(report.get("message") or ""),
                          timeout_s=20, expiration_min=120)
        except Exception:             # noqa: BLE001 - never block startup
            pass

    def _startup_dataguard(self):
        """Background half of the data-theft guard bootstrap.

        Log-file MIGRATION already ran synchronously in __init__ (it
        must finish before the logger opens any .hlog file). This
        thread only strips inherited ACLs from the data folder so only
        the current user + SYSTEM can read it. Results are surfaced in
        Diagnostics → System.
        """
        from .config import APP_DIR
        try:
            from . import dataguard
            _portable_msg = dataguard.portable_startup_check()
            if _portable_msg:
                self.log.warn(_portable_msg)
            self._dg_acl_ok = dataguard.harden_dir(APP_DIR)
            if not self._dg_acl_ok:
                self.log.warn(
                    "Data guard: the data folder ACL could not be locked to "
                    "your account + SYSTEM (OneDrive/AV lock?). Files stay "
                    "encrypted, but another Windows account could read the "
                    "folder. Retry on the next start; closing OneDrive sync "
                    "for %LOCALAPPDATA%\\HookIP usually lets it succeed.")
            else:
                # VERIFY, not assume: icacls leaves explicit foreign ACEs in
                # place unless reset first — report what is actually there.
                try:
                    if not dataguard.acl_is_hardened(APP_DIR):
                        self._dg_acl_ok = False
                        self.log.warn(
                            "Data guard: the data folder still shows "
                            "inherited or explicit access for other "
                            "principals after hardening — another Windows "
                            "account may read it.")
                    else:
                        self.log.debug(
                            "Data guard: folder ACL hardened (current user "
                            "+ SYSTEM only, verified).")
                except Exception:      # noqa: BLE001 - reporting only
                    self.log.debug("Data guard: folder ACL hardened.")
            # EMPTY-DACL REPAIR: a file created INSIDE a folder whose DACL
            # is empty inherits nothing and stays unopenable forever - the
            # user's own settings.json and session logs answered "access
            # denied". Detect the affected files and re-inherit them; this
            # is a one-shot, self-inflicted state, so repairing it is the
            # difference between a working install and a bricked one.
            try:
                _empty = dataguard.empty_dacl_paths(APP_DIR)
                if _empty:
                    _fixed = dataguard.repair_inherited_dacls(APP_DIR, _empty)
                    # HONEST COUNTS: the old line said "access is restored"
                    # even when the OS refused every DACL write (recursive
                    # icacls reports success and changes nothing on a
                    # filtered machine), so the next click still failed.
                    if _fixed >= len(_empty):
                        self.log.warn(
                            f"Data guard: {len(_empty)} file(s) in the data "
                            "folder had NO permissions at all (an empty ACL) "
                            "and could not be opened even by your own "
                            "account. Repaired all of them; they open now.")
                    elif _fixed:
                        self.log.warn(
                            f"Data guard: {len(_empty)} file(s) had no "
                            f"permissions; repaired {_fixed}. The rest are "
                            "still locked - open .hlog files individually "
                            "(each one is repaired when you pick it).")
                    else:
                        self.log.error(
                            f"Data guard: {len(_empty)} file(s) in the data "
                            "folder have NO permissions and Windows REFUSED "
                            "the repair (a security product is blocking "
                            "permission changes). Open .hlog files "
                            "individually, or add this folder to your "
                            "security software's exclusions and restart "
                            "HookIP.")
            except Exception:      # noqa: BLE001 - repair is best effort
                pass
            # plaintext-hygiene sweep: delete known legacy leftovers the
            # current code never reads (winhttp_backup.txt from the old
            # version, stale settings tmp files, old toast scripts)
            swept = dataguard.sweep_plaintext(APP_DIR)
            if swept:
                # CAP the list: a killed old build left 50 toast scripts —
                # a 50-filename paragraph made the log useless; count + 3
                # examples is the useful information
                shown = ", ".join(swept[:3])
                if len(swept) > 3:
                    shown += f" … (+{len(swept) - 3} more)"
                self.log.ok(f"Data guard: removed {len(swept)} leftover "
                            f"file(s): {shown}")
            # retention: old session logs are a years-deep browsing history
            # — keep the default window only (config: log_retention_days)
            days = int(getattr(self.cfg, "log_retention_days", 14) or 0)
            if days:
                gone = logutil.purge_old_logs(
                    os.path.join(APP_DIR, "logs"), days,
                    keep=os.path.basename(getattr(self, "_log_file", "") or ""))
                if gone:
                    self.log.ok(f"Log retention: removed {len(gone)} session "
                                f"log(s) older than {days} days")
            # legacy-entropy re-encryption: moved HERE off the startup path
            # (it re-encrypts every legacy line with one DPAPI call each —
            # minutes of first-load blocking). The CURRENT session file is
            # excluded: the logger appends to it while this thread runs.
            from . import dataguard as _dg2
            _u_files, _u_lines = _dg2.upgrade_entropy(
                self._log_dir, exclude=os.path.basename(self._log_file))
            if _u_files:
                self.log.ok(f"Data guard: re-encrypted {_u_lines} log line(s) "
                            f"in {_u_files} file(s) with the per-install key "
                            "— old generically-decryptable data is gone.")
        except Exception as exc:  # noqa: BLE001 — the guard must never block startup
            self.log.debug(f"Data guard bootstrap skipped: {type(exc).__name__}: {exc}")

    def _watch_activation(self):
        """Watch the named event a second instance signals to bring this
        window to the front (single-instance support)."""
        try:
            # the name the RESILIENT acquisition chose (primary, or the
            # alternate pair when the primary mutex was dead/faked)
            ev = winproxy._k32.CreateEventW(
                None, False, False,
                getattr(winproxy, "CHOSEN_ACTIVATE_EVENT",
                        winproxy.ACTIVATE_EVENT))
            if not ev:
                return
            # the ACK the relaunching process waits for: set only once the
            # window is really coming up, so 'no message' means the request
            # never reached a live instance
            _ack_name = winproxy._ack_event_for(getattr(
                winproxy, "CHOSEN_ACTIVATE_EVENT", winproxy.ACTIVATE_EVENT))
            ack = winproxy._k32.CreateEventW(None, False, False, _ack_name)
            if not ack:
                try:
                    winproxy._k32.CloseHandle(ev)
                except Exception:      # noqa: BLE001
                    pass
                return

            def watcher():
                winproxy.set_thread_description("hookip-activate-watch")
                # the EVENT HANDLE must be closed when the loop ends: a
                # leaked handle kept the named object alive after a clean
                # exit, so a launch in that window saw 'event open' and
                # misread the just-exited app as 'already running'
                try:
                    while not self._closing.is_set():
                        if winproxy._k32.WaitForSingleObject(ev, 1000) == 0:
                            # clear the request FIRST: a signal that lands
                            # while we restore must stay pending instead of
                            # being swallowed by this wake-up
                            try:
                                winproxy._k32.ResetEvent(ev)
                            except Exception:      # noqa: BLE001
                                pass
                            try:
                                self._ui_queue.put(("show", ()))
                            except Exception:
                                pass
                            # ACK INDEPENDENT OF THE SHOW: the request
                            # reached a live instance, which is exactly
                            # what the launcher needs to know. A window
                            # that needs nothing done (already up) must
                            # not look like a dead instance.
                            if not self._closing.is_set():
                                try:
                                    winproxy._k32.SetEvent(ack)
                                except Exception:      # noqa: BLE001
                                    pass
                        time.sleep(0.05)
                        if self._closing.is_set():
                            return
                finally:
                    for _h in (ev, ack):
                        try:
                            winproxy._k32.CloseHandle(_h)
                        except Exception:
                            pass

            threading.Thread(target=watcher, daemon=True).start()
        except Exception:
            pass

    _PUMP_TICK_MS = 150              # background-queue cadence (one timer)
    _PUMP_IDLE_MS = 500              # stopped + nothing queued: back off
    _LOG_PUMP_SLEEP_MS = 1500        # a STOPPED app: pump only on demand

    def _pump_ui(self):
        """Drain events posted by background threads (activation, updates)."""
        try:
            while True:
                kind, args = self._ui_queue.get_nowait()
                # PER-EVENT GUARD: one failing event used to abort the
                # drain loop, so every event queued BEHIND it was
                # silently never applied - a Start that "does nothing",
                # a VPN pill or update pill that never updates again.
                # A broken handler must cost ONE event, not the queue.
                try:
                    self._dispatch_ui_event(kind, args)
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.log.error(f"UI event {kind!r} failed: "
                                       f"{type(exc).__name__}: {exc}")
                    except Exception:
                        pass
        except queue.Empty:
            pass
        except Exception as exc:  # noqa: BLE001 - never stop the UI pump;
            # only a real shutdown may end it (a stray RuntimeError used to
            # kill the pump silently - the app then looked alive but deaf)
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            try:
                self.log.error(f"UI pump error: {exc}")
            except Exception:
                pass
        # NO TIMER HERE: _pump_tick owns the ONE 150 ms chain and calls
        # this body. Arming one here as well made every run of the tick
        # start ANOTHER (4 self-calls per frame, measured).

    def _pump_tick(self):
        """ONE timer drains every background queue.

        `_pump_ui` and `_pump_tray` were two independent self-perpetuating
        chains: two wake-ups per tick to ask two empty queues whether
        anything had arrived. The queues are independent, cheap to poll
        together, and each pump already isolates its own errors, so one
        chain cannot cost the other - a failing pump keeps its own timer."""
        # THE HEARTBEAT EVERY DIAGNOSTIC DEPENDS ON: the pre-draw pass only
        # runs when there is dirt, so an idle window had NO regular beat and
        # the stall watchdog reported a freeze between pre-draws (measured:
        # one false "UI THREAD BLOCKED" per second on an idle app). The
        # tick runs unconditionally; two attribute writes cost ~1 us.
        self._ui_beat_now()
        # A QUEUED LOG BURST MUST NOT SIT IN RAM: the batched sink encrypts
        # 46x cheaper per line, so a burst returns instead of writing each
        # line encrypted immediately. A burst that ends below the batch
        # size is flushed here — the same tick that drains the other
        # queues, so this costs no extra timer.
        try:
            if getattr(self.log, "has_pending_lines", lambda: False)():
                self.log.flush_pending()
        except Exception:          # noqa: BLE001 - never stop the tick
            pass
        try:
            self._pump_log_watchdog()
        except Exception:          # noqa: BLE001 - never stop the tick
            pass
        for pump in (self._pump_ui, self._pump_tray):
            try:
                pump()
            except Exception as exc:      # noqa: BLE001 - never stop the tick
                try:
                    self.log.error(f"background pump failed: "
                                   f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
        # THE LOG IS THE ONE VIEW A STOPPED APP MUST KEEP WAKING, but a
        # STOPPED session used to run a FULL pump pass every 250 ms just to
        # find an empty queue (7 passes in 2 s idle, measured). The pump
        # sleeps while there is nothing to render and is woken by whoever
        # logs something (Log.on_write) or by the view asking for it.
        # (The pump decides for itself: a sleeping pump reschedules LAZILY,
        # and an early return here used to kill the tick's own re-arm, so
        # the tray and UI queues went deaf after the first idle pass.)
        if getattr(self, "_log_wake_flag", False):
            self._log_wake_flag = False
            self._schedule_log_pump(0)
        if getattr(self, "_log_pump_after", None) is None:
            self._schedule_log_pump(0)
        if getattr(self, "_closing", None) and self._closing.is_set():
            return                 # the window is gone: no timer to re-arm
        # ADAPTIVE CADENCE: 150 ms while a session runs (tray clicks and
        # worker events must feel instant), 500 ms for an idle, stopped
        # window with nothing to drain - and a posted event pokes the
        # chain awake immediately (_wake_pump_tick), so the idle cadence
        # never delays anything the user can see.
        _delay = (App._PUMP_TICK_MS if getattr(self, "running", False)
                  else App._PUMP_IDLE_MS)
        try:
            self._pump_tick_after = self.root.after(_delay, self._pump_tick)
        except (tk.TclError, RuntimeError):
            return

    def _dispatch_ui_event(self, kind, args):
        """Apply ONE queued UI event. Raises on a broken handler - the
        caller isolates and logs it so the rest of the queue still runs."""
        if kind == "show":
            self._show_self()
        elif kind == "session_end":
            self._handle_session_end()
        elif kind == "suspend":
            self._handle_suspend()
        elif kind == "resume":
            self._handle_resume(args[0] if args else "broadcast",
                                args[1] if len(args) > 1 else 0.0)
        elif kind == "pinned":
            self._on_pinned_name(*args)
        elif kind == "update":
            self._update_result(*args)
        elif kind == "diag_done":
            for b in self._diag_buttons:
                _set_state(b, "normal")
        elif kind == "forced_stop":
            self._on_forced_stop()
        elif kind == "emergency_done":
            self._set_running_ui(False)
        elif kind == "restore_belt":
            self._restore_belt_note(args[0] if args else "")
        elif kind == "reapply":
            self._reapply_system_proxy(args[0] if args else True)
        elif kind == "reapply_drift":
            # DEBOUNCE: another VPN/proxy tool can flip the setting
            # briefly while applying its own policy. Re-read after
            # a short settle and only warn/repair if the drift is
            # STILL present (the old path warned immediately and
            # could fight a tool that had already restored HookIP).
            _r = args[0] if args else None
            try:
                self.root.after(
                    300, lambda rr=_r: self._confirm_proxy_drift(rr))
            except (tk.TclError, RuntimeError):
                self._confirm_proxy_drift(_r)
        elif kind == "vpn":
            self._apply_vpn_state(args[0] if args else None)
        elif kind == "upstream_ui":
            try:
                self.upstream_var.set(str(args[0]) if args else "")
            except (tk.TclError, RuntimeError, AttributeError):
                pass
        elif kind == "dl_progress":
            mb, note = (args + ("",))[:2]
            try:
                self._dl_btn.configure(
                    text=f"downloading… {mb:.1f} MB{(' ' + note) if note else ''}")
            except tk.TclError:
                pass
        elif kind == "dl_done":
            self._handle_dl_done(bool(args and args[0]))
        elif kind == "auto_install":
            self._install_downloaded(auto=True)
        elif kind == "restore_probe":
            # args IS the (probe_ok, detail) tuple — passing only
            # args[0] handed _apply_restore_probe a bare bool and
            # crashed the pump ('bool' object is not subscriptable)
            self._apply_restore_probe(args if args else None)
        elif kind == "autostart_elsewhere":
            self.log.warn(
                "Start with Windows pointed at another copy of HookIP ("
                + winproxy.autostart_exe(str((args or ("",))[0]))
                + ") - after a sign-out Windows would have started THAT "
                "build, which is why the version looked wrong after a "
                "restart. Repointed at this one ("
                + os.path.abspath(sys.executable) + "). If the old copy is "
                "still installed, remove it: its next launch would repoint "
                "the entry back.")
        elif kind == "autostart_problem":
            self.log.warn("Start with Windows may start HookIP with a "
                          "different setup: " + str((args or ("",))[0]))
        elif kind == "autostart_dupes":
            self.log.warn(
                "More than one startup entry opens HookIP ("
                + ", ".join(str(x) for x in (args or ((),))[0])
                + ") - at sign-in they can start two copies of possibly "
                "different versions. Remove the extra entry in Task "
                "Manager > Startup apps.")
        elif kind == "autostart_repaired":
            self.cfg.start_with_windows = True
            try:
                self.autostart_var.set(True)
            except Exception:   # noqa: BLE001 — widget may not exist
                pass
            self.log.debug("Start-with-Windows entry repaired (it was "
                           "missing while the setting was ON).")

    def _handle_dl_done(self, ok):
        """A download finished: on a verified download the app now updates
        ITSELF — no manual step, no second app. The running exe is renamed
        to .old, the new one takes the SAME NAME, HookIP closes fully and
        a waiter relaunches it (auto-install on a frozen build; the dev
        python build keeps the manual 'Install now' button)."""
        self._downloading = False
        dest = getattr(self, "_downloaded_path", None)
        try:
            if ok and dest and os.path.isfile(dest):
                if getattr(sys, "frozen", False):
                    _set_state(self._dl_btn, "disabled",
                               text="installing…")
                    self._ui_queue.put(("auto_install", ()))
                else:
                    _set_state(self._dl_btn, "normal",
                               text="▶ Install now",
                               command=self._install_downloaded)
            else:
                _set_state(
                    self._dl_btn, "normal",
                    text=(f"⬇ Download {self._pending_ver}"
                          if getattr(self, "_pending_ver", None)
                          else "⬇ Download"),
                    command=self._download_update)
        except tk.TclError:
            pass


    def _pump_tray(self):
        try:
            while True:
                ev = self.tray.events.get_nowait()
                kind = ev[0]
                try:
                    if kind == "show":
                        self._show_self()
                    elif kind == "toggle":
                        self.toggle()
                    elif kind == "menu":
                        # legacy Win32-menu event from an older tray build —
                        # kept so a hot-swapped tray module never strands an
                        # unhandled event
                        self._show_self()
                    elif kind == "restore":
                        # native tray menu: rescue the system proxy without
                        # first showing the window (crash/ghost-proxy case)
                        self._manual_restore()
                    elif kind == "update":
                        self.check_updates(manual=True)
                    elif kind == "exit":
                        # the pump re-arms itself below; on_close DESTROYS
                        # the window, so a re-armed callback would fire on
                        # a dead Tk ("invalid command name") - mark closed
                        self._closing.set()
                        self.on_close()
                        return
                except Exception as exc:  # noqa: BLE001 — one bad tray
                    # action must not strand the events queued behind it
                    # (the tray then "does nothing" until a restart)
                    try:
                        self.log.error(f"tray event {kind!r} failed: "
                                       f"{type(exc).__name__}: {exc}")
                    except Exception:
                        pass
        except queue.Empty:
            pass
        except Exception as exc:  # noqa: BLE001 - never stop the tray pump
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            try:
                self.log.error(f"tray pump error: {exc}")
            except Exception:
                pass
        # NO TIMER HERE: _pump_tick owns the 150 ms cadence for every
        # background queue (two chains for two empty queues was the
        # idle cost this change removes)


    # -- update check ----------------------------------------------------
    UPDATE_REPO = "justcamop555-pixel/HookIP"
    # checksum fetched at CHECK time (see _update_worker.tag_checksum);
    # None until a check completes
    _update_sha_pre = None
    # NO third-party mirrors: the update bytes and the checksum both come
    # from GitHub only — a mirror serving a swapped exe would defeat the
    # whole fail-closed design. Unreachable CDN ↻ download fails visibly,
    # it does not fall back to untrusted infrastructure.

    # ONE definition of each numeric range: the field hint, the Start gate
    # and the diagnostics report were three copies of the same literals
    # (they drift silently — the port field once accepted 0 while Start
    # rejected it).
    _PORT_RANGE = (1, 65535)
    _FRAG_RANGE = (1, 255)

    @staticmethod
    def _parse_int_field(raw, lo, hi):
        """(value, "") or (None, reason) for a numeric Settings field.

        The reason is user-facing and completes the sentence "Local port
        <reason>": it never repeats the range the caller already shows in
        the field hint.
        """
        try:
            v = int(str(raw).strip())
        except (TypeError, ValueError):
            return None, "must be a whole number"
        if not (lo <= v <= hi):
            return None, f"must be {lo}–{hi}"
        return v, ""

    def _numeric_field_value(self, var_name, cfg_attr):
        """The field's text, or the SAVED value when the widget is absent.

        Start must never die on a not-yet-built (or duck-typed) Settings
        field: the saved setting is the correct fallback, and it is what
        the lazy builder would have put in the box anyway."""
        try:
            return getattr(self, var_name).get()
        except (AttributeError, tk.TclError):
            return getattr(self.cfg, cfg_attr, None)

    def _validate_numeric_fields_deferred(self, *_):
        """One validation pass per short idle, not one per keystroke.

        The trace fires synchronously inside Tcl on every edit; a paste of

        a long number used to run the socket probe dozens of times on the

        UI thread (Settings appeared to hang). Bounded: at most one

        pending pass; a newer keystroke simply reuses it.

        """
        if getattr(self, "_validate_after", None) is not None:
            return
        try:
            self._validate_after = self.root.after(
                60, self._validate_numeric_fields)
        except (tk.TclError, RuntimeError, AttributeError):
            self._validate_after = None
            self._validate_numeric_fields()

    def _validate_numeric_fields(self, *_):
        self._validate_after = None
        _val_t0 = time.perf_counter()
        try:
            return self._validate_numeric_fields_inner()
        finally:
            self._perf_slow("Settings field validation",
                            (time.perf_counter() - _val_t0) * 1000.0, 80.0)

    def _validate_numeric_fields_inner(self, *_):
        """Live port/fragment validation: invalid entries turn red and show
        the valid range right next to the field. Tolerates the lazy
        Settings tab (widgets may not exist yet — the trace that drives
        this is registered during the build).

        The START BUTTON mirrors the result: an out-of-range field disables
        it (grey, with the reason in its tooltip) instead of letting Start
        log an error the user may never see.
        """
        try:
            _p_val, _p_err = App._parse_int_field(self.port_var.get(),
                                                 *App._PORT_RANGE)
        except (tk.TclError, AttributeError):
            _p_val, _p_err = None, "1–65535"
        ok_p = _p_val is not None
        try:
            _f_val, _f_err = App._parse_int_field(self.frag_var.get(),
                                                 *App._FRAG_RANGE)
        except (tk.TclError, AttributeError):
            _f_val, _f_err = None, "1–255"
        ok_f = _f_val is not None
        try:
            ok_r = 0 <= int(self.retention_var.get()) <= 3650
        except (ValueError, tk.TclError, AttributeError):
            ok_r = getattr(self, "retention_var", None) is None
        try:
            self.port_e.configure(foreground=FG if ok_p else ERR)
            self.frag_e.configure(foreground=FG if ok_f else ERR)
            self.port_hint.configure(
                text="" if ok_p else (_p_err or "1–65535"))
            self.frag_hint.configure(
                text="" if ok_f else (_f_err or "1–255"))
            # SAME RULE AS THE PORT: a fragment size is read from cfg when a
            # CONNECTION starts, and cfg is only updated at Start - so a
            # value typed mid-session is not live. The port field already
            # says "press Stop, then Start"; the fragment field said nothing,
            # which read like an instant change that never happened.
            if (ok_f and _f_val is not None and self.running
                    and _f_val != getattr(self.cfg, "fragment_size", None)):
                self.frag_hint.configure(text="applies at next Start",
                                         fg=MUTED)
            self.retention_e.configure(foreground=FG if ok_r else ERR)
            self.retention_hint.configure(
                text="" if ok_r else "0–3650 days")
            # live availability probe — identical to Start's exclusive bind,
            # so what it says here is exactly what Start will see.
            # While the proxy is RUNNING the probe still works for a NEW
            # port (our listener holds a different one) — with a hint that
            # the change needs Stop → Start; typing the running port gets
            # the 'HookIP itself' answer instead of a scary 'in use'.
            avail_txt, avail_fg = "", MUTED
            # PROBE ONCE PER VALUE: this runs on EVERY keystroke of the
            # port field (and of the retention field). The old code opened
            # a socket and bound it synchronously each time - an AV-hooked
            # or slow bind on the UI thread is exactly the "Settings froze
            # / application not responding" report. Cache the verdict per
            # (port, running) for a short window instead.
            _cache = getattr(self, "_port_avail_cache", None)
            if _cache is None:
                _cache = self._port_avail_cache = {}
            if ok_p and _p_val is not None:
                p_num = int(_p_val)
                _key = (p_num, bool(self.running))
                _hit = _cache.get(_key)
                if _hit is not None and time.monotonic() - _hit[0] < 30.0:
                    avail_txt, avail_fg = _hit[1], _hit[2]
                    probe = False         # fresh verdict, skip the bind
                else:
                    _cache.pop(_key, None)
                    probe = True
                if probe and self.running and p_num == self.cfg.port:
                    avail_txt, avail_fg = "in use by HookIP (running)", OK
                elif probe:
                    # ONE definition of "usable" (hookip/portfree.py): this
                    # probe, the "Find free" button and Start's own bind
                    # used to be three slightly different socket tests.
                    _ok_p, _why_p = portfree.probe(p_num)
                    if _ok_p:
                        if self.running:
                            avail_txt, avail_fg = ("free — press ⏹ Stop, then "
                                                   "▶ Start to switch"), WARN
                        elif p_num <= 1023:
                            avail_txt, avail_fg = "well-known port — may clash", WARN
                        else:
                            avail_txt, avail_fg = "free", OK
                        # THE V6 TWIN: the port NUMBER is per address family
                        # on Windows, so a `[::1]:port` app would reach that
                        # listener instead of HookIP. Never imply otherwise.
                        if portfree.v6_listener(p_num):
                            avail_txt += " · [::1]:%d is taken by another app" \
                                % p_num
                            avail_fg = WARN
                    elif "reserved" in _why_p or "policy" in _why_p:
                        # the reason already carries its advice ("... — pick
                        # another port"); do not append it twice
                        avail_txt, avail_fg = _why_p, ERR
                    else:
                        avail_txt, avail_fg = "in use — Start may fail", ERR
                    if probe:
                        _cache[_key] = (time.monotonic(), avail_txt,
                                        avail_fg)
            try:
                self.port_avail.configure(text=avail_txt, fg=avail_fg)
            except (tk.TclError, AttributeError):
                pass
            # header badge follows the live entry while the proxy is off
            # (lazy tab: also guard port_var itself)
            pv = getattr(self, "port_var", None)
            if not self.running and ok_p and pv is not None:
                self.port_badge.configure(text=f"127.0.0.1:{pv.get()}")
            # START BUTTON MIRROR: a field the user has to fix first is
            # stated on the button itself, not only in the log.
            _valid = ok_p and ok_f and ok_r
            _btn = getattr(self, "start_btn", None)
            if _btn is not None and not self.running \
                    and not getattr(self, "_starting", False):
                if _valid:
                    _set_state(_btn, "normal")
                    if getattr(self, "start_tip", None):
                        self.start_tip.set_text(
                            "▶ Turn the proxy on: fragments TLS handshakes so "
                            "DPI can't read the site name, and points "
                            "Windows at HookIP.\n"
                            "Also sends a 'protecting you' notification.")
                else:
                    _bad = ("Local port must be 1–65535" if not ok_p else
                            "Fragment size must be 1–255" if not ok_f else
                            "Log retention must be 0–3650 days")
                    _set_state(_btn, "disabled")
                    if getattr(self, "start_tip", None):
                        self.start_tip.set_text(
                            f"▶ Fix the highlighted field in Settings first — "
                            f"{_bad}. Start stays disabled until the "
                            "value is valid.")
        except (tk.TclError, AttributeError):
            pass
        return ok_p and ok_f and ok_r

    # Find free: how many random candidates to try before giving up. Small
    # enough that a click stays snappy, large enough that a band with a
    # reserved block in it still finds a port.
    _FIND_FREE_TRIES = 48

    def _find_free_port(self):
        """Fill the field with a RANDOM free port.

        ONE CLICK = ONE RANDOM PORT, by request. This is deliberately not a
        counter: pressing the button twice should give two unrelated
        numbers, so it is not a sequential walk you have to babysit. It
        never returns the port that is already in the field (that made the
        button look dead) and never returns one Start would then refuse.

        Range: the classic 9000-9899 band first - the band every guide and
        video names, so the number looks familiar - then a wider band if
        that one really is exhausted.

        Two costs are kept OFF the click: Windows' exclusion ranges are read
        ONCE per session (a netsh call is ~50-100 ms, and the answer only
        changes when a service starts), and each allowed candidate is
        filtered by the cheap exclusions/[::1] checks before the socket
        probe is spent on it.
        """
        if self.running:
            self.log.info("The proxy is running on its own port - stop it "
                          "before changing the setting.")
            return
        try:
            self._ensure_settings_built()
        except Exception:   # noqa: BLE001 - a failed build just logs below
            pass
        if getattr(self, "port_var", None) is None:
            self.log.error("Settings are not available - cannot fill a port.")
            return
        try:
            cur = int(self.port_var.get())
        except (ValueError, tk.TclError):
            cur = int(getattr(self.cfg, "port", 8890))

        # A CLICK FLOOD IS A UI BUG, NOT A FEATURE: a press-and-hold (or a
        # stuck button under remote-input software) used to fire this once
        # per auto-repeat and log a line per port - the log showed 80+
        # "Port N is free" lines in 30 s. A person can press a mouse button
        # about every 120 ms, so anything faster is an auto-repeat and is
        # dropped; real presses always get through.
        _now = time.monotonic()
        _last = getattr(self, "_find_free_at", 0.0)
        if _now - _last < 0.08:
            return
        self._find_free_at = _now

        reserved = self._find_free_reserved()
        seen = []
        found = None
        for lo, hi in ((9000, 9899), (10000, 65000)):
            for _ in range(self._FIND_FREE_TRIES):
                p = random.randint(lo, hi)
                if p == cur or p in seen:
                    continue
                seen.append(p)
                # cheap filters first: no socket for a number Windows has
                # reserved or whose [::1] twin is somebody else's listener
                if reserved and portfree.in_reserved(p, reserved):
                    continue
                if portfree.v6_listener(p):
                    continue
                if portfree.probe(p)[0]:
                    found = p
                    break
            if found is not None:
                break
        if found is None:
            self.log.error(
                "No free port found in 9000-9899 or 10000-65000 "
                f"({self._FIND_FREE_TRIES} random tries each) - type one "
                "manually.")
            return
        self.port_var.set(str(found))
        self.log.info(f"Port {found} is free - filled into Settings "
                      "(applies on next Start).")

    def _find_free_reserved(self):
        """Windows' exclusion ranges, read once and remembered.

        They refuse a bind with access-denied, which looks like "in use"
        to a socket probe, so Find free must skip them rather than burn a
        random try on each. The list only changes when a service (Hyper-V,
        WSL, Docker, ...) starts, so re-reading it per click was a netsh
        call on the UI thread.
        """
        cached = getattr(self, "_find_free_reserved_cache", None)
        if cached is not None and time.monotonic() - cached[0] < 600.0:
            return cached[1]
        ranges = portfree.reserved_ranges()
        self._find_free_reserved_cache = (time.monotonic(), ranges)
        return ranges

    @staticmethod
    def _unusable_in_pac(p):
        """Patterns the served PAC must skip (they would corrupt its JS):
        control characters, quotes, backslashes, ';'. Mirrors the guard
        in ProxyServer._serve_pac — keep both in sync (';' is also the
        WinINET ProxyOverride separator, so every side drops it)."""
        return (any(ord(c) < 0x20 or ord(c) == 0x7f for c in p)
                or '"' in p or "'" in p or "\\" in p or ";" in p)

    def _upstream_gone(self):
        """Detection found no network proxy on this network. Clear the
        configured upstream ONLY when it was DETECTION that set it (a
        proxy the user typed themselves stays). Without this, HookIP
        kept chaining through a dead LAN proxy forever after the user
        left the restricted Wi-Fi — every connection failing with no
        hint why. Returns True when something was cleared."""
        cur = str(getattr(self.cfg, "upstream_proxy", "") or "")
        if cur and cur == getattr(self, "_detected_upstream", None):
            self.cfg.upstream_proxy = ""
            self._detected_upstream = None
            self.log.ok(
                "This network no longer publishes its own proxy — upstream "
                "chaining disabled, HookIP connects directly again.")
            self._ui_queue.put(("reapply", (False,)))
            return True
        return False

    def _report_exclusions(self, pats):
        """Make exclusions VISIBLE at Start. The PAC silently skips
        patterns that would corrupt its script (quote/backslash), and a
        bare '*' excludes EVERY domain (HookIP would pass all sites
        through unfragmented and 'do nothing') — both used to be
        invisible until something broke."""
        if not pats:
            self.log.info("No domain exclusions configured.")
            return
        from .proxy import catchall_pattern   # deferred (exe load speed)
        shown = ", ".join(pats[:5]) + (
            f" … (+{len(pats) - 5} more)" if len(pats) > 5 else "")
        self.log.info(f"{len(pats)} domain exclusion(s) active: {shown}")
        # WinINET silently truncates the manual ProxyOverride when it
        # outgrows its internal buffer (~2 KB) — bypass entries beyond
        # the cap vanish and traffic goes through HookIP instead. The
        # tunnel side still excludes them, so the OUTCOME stays right,
        # just with an extra hop; PAC mode has no such limit. Warn once
        # so the user knows WHY manual mode behaves slightly differently
        try:
            total = _bypass_list_chars(pats)
            if total > 1900:
                self.log.warn(
                    f"The exclusion list is large (bypass list ~{total} "
                    "chars) — Windows truncates the manual-mode bypass "
                    "list around 2 KB, so some entries are handled with "
                    "an extra hop there. Fewer or narrower patterns fix "
                    "it; PAC mode has no such limit.")
        except Exception:              # noqa: BLE001 — warn is best effort
            pass
        # WARN ONCE PER DISTINCT PROBLEM, not once per launch. A static
        # configuration mistake (an exclusion that covers a whole TLD) is
        # re-detected every Start and used to be re-logged every time; with
        # error reporting on, that also meant the SAME warning was uploaded
        # again and again (four identical rows in one day). The advice has
        # not changed since the user last saw it, so repeating it adds
        # nothing but noise - in the log AND on the wire.
        #
        # Persisted in the config, not a per-session set: a fresh set each
        # launch would repeat the warnings at every restart, which is what
        # the log showed. A FIXED exclusion is dropped from the stored list
        # below, so deliberately re-adding it warns again.
        try:
            _seen = set(self.cfg.warned_config or ())
        except (AttributeError, TypeError):
            _seen = set()
        _active = set()
        for p in pats:
            if self._unusable_in_pac(p):
                _key = "pac:" + p
                _active.add(_key)
                if _key in _seen:
                    continue
                self.log.warn(
                    f"Exclusion '{p}' is IGNORED by the served PAC (it "
                    "would corrupt the script) — remove or fix it in "
                    "Settings → Excluded domains.")
            elif "?" in p and "." in p:
                # ProxyOverride has no '?' wildcard: the pattern is a
                # live glob on the tunnel/PAC but UNREPRESENTABLE in
                # Windows manual mode — its bypass entries used to be
                # dead literals that silently disagreed with the other
                # sides. Now skipped there (NO_PROXY parity) — manual
                # mode gives those hosts an extra Hop through HookIP.
                _key = "qmark:" + p
                _active.add(_key)
                if _key in _seen:
                    continue
                self.log.warn(
                    f"Exclusion '{p}' uses a '?' wildcard — PAC and the "
                    "tunnel honor it, but Windows manual-mode bypass has "
                    "no '?' wildcard: in manual mode those hosts take an "
                    "extra hop through HookIP instead of going direct.")
            elif catchall_pattern(p):
                # '*', '*.' and '*.*' all disable HookIP on all three
                # sides (tunnel, PAC, ProxyOverride). The old check knew
                # only the two literal spellings, so '*.*' slipped through
                # unwarned while it bypassed every dotted host.
                _key = "all:" + p
                _active.add(_key)
                if _key in _seen:
                    continue
                self.log.warn(
                    f"Exclusion '{p}' matches EVERY domain — all sites go "
                    "DIRECT (unfragmented) and HookIP will appear to do "
                    "nothing. Remove it unless you really mean that.")
            elif _is_tld_wide(p):
                # "*.com" is ONE character away from "*.example.com" and
                # takes every .com site out of the tunnel - unfragmented,
                # with no log line per site and nothing in the UI. The PAC
                # matcher already treats it as a glob; this names it.
                _key = "tld:" + p
                _active.add(_key)
                if _key in _seen:
                    continue
                self.log.warn(
                    f"Exclusion '{p}' covers an ENTIRE top-level domain — "
                    "every site ending in it goes DIRECT (unfragmented). "
                    "If you meant one site, write its full domain "
                    "(e.g. site.com or *.site.com).")
        # REMEMBER WHAT WAS WARNED, and forget problems that no longer
        # exist so re-adding the pattern warns again.
        _keep = {k for k in _seen | _active if k.split(":", 1)[1] in pats}
        try:
            if sorted(_keep) != sorted(self.cfg.warned_config or ()):
                self.cfg.warned_config = sorted(_keep)
                save = getattr(self.cfg, "save", None)
                if callable(save):
                    save()
        except Exception:              # noqa: BLE001 — never block Start
            pass

    def _parse_excluded(self):
        """Read the excluded-domains box: trimmed, lowercased, deduped,
        tolerant of pasted URLs (https://sub.example.com/ → sub.example.com)
        and of comment lines."""
        out, seen = [], set()
        for ln in self.excl_text.get("1.0", "end").splitlines():
            ln = ln.strip().lower()
            if not ln or ln.startswith("#"):
                continue
            # Detect URL shape BEFORE removing the scheme: a bare pattern
            # may legitimately contain the PAC/shExpMatch wildcard `?`
            # (exam?le.com). The old unconditional split("?") turned it
            # into a different, dead exclusion — while the tunnel and PAC
            # both understand the wildcard.
            _was_url = bool(re.match(r"^[a-z0-9+.-]+://", ln)
                            or ln.startswith("//") or "/" in ln)
            ln = re.sub(r"^[a-z0-9+.-]+://", "", ln)      # strip scheme
            ln = re.sub(r"^/+", "", ln)
            ln = ln.split("/")[0]
            if _was_url:
                ln = ln.split("?")[0]                     # URL query only
            ln = ln.split("#")[0].split("@")[-1]
            # a pasted 'https://host:8080/x' used to keep ':8080' — a
            # pattern that never matched the domain anywhere (exclusions
            # are domain-scoped; PAC and WinINET have no port concept)
            if ln.startswith("[") and "]" in ln:
                ln = ln[1:].split("]")[0]
            elif ln.count(":") == 1 and ln.split(":", 1)[1].isdigit():
                ln = ln.split(":", 1)[0]
            ln = ln.strip(". ")                            # stray dots
            if ln and ln not in seen:
                seen.add(ln)
                out.append(ln)
        return out

    def _update_excl_count(self):
        """Refresh the live exclusion summary under the editor."""
        try:
            n = len(self._parse_excluded())
            self.excl_count.configure(
                text=(f"{n} pattern(s) active" if n else
                      "No exclusions — all traffic goes through HookIP"),
                fg=MUTED if n else DIM)
        except (tk.TclError, AttributeError, RuntimeError):
            pass

    def _reset_excluded(self):
        if self.running:
            self.log.info("The proxy is running — stop it before changing "
                          "excluded domains.")
            return
        self.excl_text.delete("1.0", "end")
        self.excl_text.insert("1.0", "\n".join(DEFAULTS["excluded"]))
        self._update_excl_count()
        self.log.info("Excluded domains reset to defaults (applied on next Start).")

    def _toggle_autostart(self):
        """Settings → Startup checkbox: apply the HKCU Run entry RIGHT AWAY
        (not on the next Start) — the user's intent is about Windows
        booting, not about the proxy running. Also persists the setting
        immediately: closing the app must not silently undo it."""
        enable = bool(self.autostart_var.get())
        prev = bool(self.cfg.start_with_windows)
        self.cfg.start_with_windows = enable
        ok, detail = winproxy.set_autostart(enable)
        if ok:
            self._cfg_save()
            if enable:
                self.log.ok("HookIP will start when Windows starts (you can "
                            "still stop it in the tray). The proxy itself "
                            "stays OFF until you press Start.")
                # THE SAME CONFLICTS THE LAUNCH REPAIR REPORTS, AT THE
                # MOMENT THE USER TICKS THE BOX: a portable copy is
                # started from the user folder (different data than a
                # double-click), and a second Run/RunOnce entry opens
                # another HookIP.exe at the same logon - two versions,
                # one refusing the other. Telling them now is when it is
                # actionable, not after the next restart goes wrong.
                try:
                    for _what in winproxy.launch_problems(
                            winproxy.get_autostart_command()):
                        self.log.warn("Start with Windows: " + _what)
                    _dupes = winproxy.dupe_run_entries()
                    if _dupes:
                        self.log.warn(
                            "Start with Windows: more than one startup "
                            "entry opens HookIP (" + ", ".join(_dupes)
                            + ") - at sign-in they can start two copies "
                            "of possibly different versions.")
                except Exception:      # noqa: BLE001 - advice only
                    pass
            else:
                self.log.ok("HookIP will no longer start with Windows.")
            return
        # the registry write failed (e.g. policy lock-down): revert the
        # checkbox and the in-memory setting so the UI reflects reality
        self.cfg.start_with_windows = prev
        self.autostart_var.set(prev)
        self.log.error("Could not update the start-with-Windows setting: "
                       + detail)

    def _sync_cli_env_on_start(self, cfg):
        """Apply or clear the CLI-tool env entries as part of Start.

        Enabling "Route CLI tools" while the proxy is stopped only
        REMEMBERED the choice: Start used to write the system proxy but
        never the env entries, so git/curl/pip launched between Start and
        the first dashboard tick went direct, and the guard then
        "re-asserted" them with a false 'entries vanished' warning.

        Disabling while stopped left the previous session's entries (a
        crash can outlive the watchdog cleanup) pointing at a dead port.
        Clearing only value-matched entries keeps a foreign tool's setup
        untouched. Best-effort: a CLI-routing failure must never abort
        Start."""
        try:
            _sys_bypass = winproxy.env_system_bypass()
            if getattr(cfg, "env_proxy", False):
                ok, detail = winproxy.set_user_env_proxy(
                    cfg.port, excluded=getattr(cfg, "excluded", None),
                    system_bypass=_sys_bypass)
                if ok:
                    if "nothing to do" not in str(detail).lower():
                        _armed_at = time.time()
                        _partial = "kept another tool's" in detail
                        _cli_msg = (
                            ("CLI-tool routing PARTLY armed — " if _partial
                             else "CLI-tool routing armed — ")
                            + detail
                            + " Open a NEW terminal/process; "
                              "already-running shells keep their "
                              "old environment.")
                        if "NO_PROXY=*" in detail:
                            self.log.warn(_cli_msg)
                        elif _partial:
                            self.log.warn(_cli_msg)
                        else:
                            self.log.ok(_cli_msg)
                        self._warn_stale_cli_processes(_armed_at)
                else:
                    self.log.warn("CLI-tool routing could not be enabled: "
                                  + detail)
            else:
                cleared, detail = winproxy.clear_user_env_proxy(
                    cfg.port, excluded=getattr(cfg, "excluded", None),
                    system_bypass=_sys_bypass)
                if cleared:
                    self.log.info("Cleared stale CLI-tool env routing ("
                                  + detail + ").")
        except Exception as exc:  # noqa: BLE001 — never abort Start
            self.log.warn("CLI-tool routing update failed: "
                          f"{type(exc).__name__}: {exc}")

    def _toggle_verbose(self):
        """Verbose log applies IMMEDIATELY (a live diagnostics switch),
        not at the next Start: waiting for Stop made turning detail ON
        while reproducing a problem useless. The choice is saved at once
        when Remember settings is on, so it survives the next launch."""
        on = bool(self.verbose_var.get())
        self.log.verbose = on
        self.cfg.verbose = on
        if getattr(self, "running", False):
            self._cfg_save("Verbose")
    
    
    def _env_clear_result(self, cleared, detail, where):
        """Report a CLI-environment cleanup HONESTLY.

        clear_user_env_proxy returns (False, "nothing to clear") when there
        was nothing of ours - a normal no-op. It ALSO returns
        (False, "registry write failed: ...") when the DELETE failed, and
        every caller used to discard that: a dead-port HTTP_PROXY then
        survived every stop/crash path while the UI said the internet was
        back, and git/curl/pip kept failing with no explanation.

        Returns True when nothing is wrong (cleared, or genuinely nothing
        to clear) and False when the cleanup FAILED.
        """
        try:
            if cleared:
                return True
            _d = str(detail or "")
            if _d.lower().startswith("registry write failed"):
                self.log.warn(
                    f"CLI-tool environment entries could NOT be removed "
                    f"({where}): {_d} - git/curl/pip may keep pointing at "
                    "HookIP's old port. Remove HTTP_PROXY/HTTPS_PROXY in "
                    "Windows 'Edit environment variables' if a tool "
                    "misbehaves.")
                return False
        except Exception:      # noqa: BLE001 - reporting must never raise
            pass
        return True

    def _warn_stale_cli_processes(self, armed_at):
        """Name already-running CLI sessions that will NOT see the new env.

        Windows passes HKCU\\Environment to processes at creation (after
        the broadcast); an open cmd/PowerShell/git/Node session keeps its
        old block forever. Detection turns the generic "open a new
        terminal" sentence into an actionable list."""
        try:
            stale = winproxy.running_cli_processes(before=armed_at)
        except Exception:      # noqa: BLE001 - advisory only
            return
        if not stale:
            return
        try:
            self.log.warn(
                "CLI-tool routing is active only for processes started "
                "after it was armed. Already running (old environment): "
                + ", ".join(stale[:8])
                + (" …" if len(stale) > 8 else "")
                + " — restart those terminals/tools to route them "
                "through HookIP.")
        except Exception:      # noqa: BLE001
            pass

    def _toggle_fullscreen(self):
        """Settings → "Allow fullscreen / maximize": applies IMMEDIATELY
        (no Stop needed) and is saved at once when Remember settings is on.
        Turning it OFF on a maximized window restores the saved size."""
        allow = bool(self.fs_var.get())
        self.cfg.fullscreen_allowed = allow
        if not allow:
            try:
                if self.root.attributes("-fullscreen"):
                    self.root.attributes("-fullscreen", False)
            except (tk.TclError, AttributeError):
                pass
        self._lock_window_style()
        self._cfg_save("Fullscreen")
        if allow:
            self.log.info("Fullscreen/maximize allowed — View → Maximize, "
                          "F11 for fullscreen.")
        else:
            self.log.info("Fullscreen/maximize disabled — the window keeps "
                          "its resizable frame.")

    def _build_view_menu(self):
        """A View menu with Maximize / Restore / Fullscreen / Default size
        and the Enable-Disable fullscreen switch itself."""
        m = tk.Menu(self.root, tearoff=0)
        m.add_command(label="Maximize  (allowed / locked by the setting)",
                       command=self._maximize_window)
        m.add_command(label="Restore saved size",
                       command=self._restore_window_size)
        m.add_command(label="Fullscreen  (F11)", command=self._toggle_user_fullscreen)
        m.add_separator()
        m.add_command(label="Allow fullscreen / maximize",
                       command=self._flip_fullscreen_setting)
        # the menu is not a menubar on this window (it has no native menu
        # bar): it opens from the title-bar system menu shortcut and F10
        self._view_menu = m
        try:
            self.root.bind("<F11>", self._toggle_user_fullscreen, add="+")
            self.root.bind("<F10>",
                           lambda _e: self._popup_view_menu(), add="+")
            # the title bar / taskbar icon menu cannot be extended from Tk;
            # Alt+Space opens the system menu, Alt+V is our View menu
            self.root.bind("<Alt-v>",
                           lambda _e: self._popup_view_menu(), add="+")
        except tk.TclError:
            pass

    def _popup_view_menu(self):
        try:
            m = self._view_menu
            m.tk_popup(self.root.winfo_pointerx(),
                       self.root.winfo_pointery())
        except (tk.TclError, AttributeError):
            pass

    def _toggle_user_fullscreen(self, _event=None):
        """F11 / View → Fullscreen. Refused while the setting is off, with
        an explicit log line instead of a silent no-op."""
        if not self._fullscreen_allowed():
            self.log.info("Fullscreen is disabled — Settings → Window → "
                          "\"Allow fullscreen / maximize\" turns it on.")
            return "break"
        try:
            self.root.attributes("-fullscreen",
                                 not bool(self.root.attributes("-fullscreen")))
        except tk.TclError:
            pass
        return "break"

    def _maximize_window(self):
        """View → Maximize. Turning it ON from a locked window also turns
        the setting on (that IS what the menu item means), so the state the
        user clicked is the state that gets saved."""
        if not self._fullscreen_allowed():
            if hasattr(self, "fs_var"):
                self.fs_var.set(True)
            self.cfg.fullscreen_allowed = True
            self._lock_window_style()
            self._cfg_save("Fullscreen")
            self.log.info("Fullscreen/maximize allowed — the window is "
                          "maximized. Settings → Window turns it back off.")
        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

    def _restore_window_size(self):
        try:
            if self._is_maximized():
                self.root.state("normal")
            if self.root.attributes("-fullscreen"):
                self.root.attributes("-fullscreen", False)
            self.root.geometry(self._restore_geometry())
        except (tk.TclError, AttributeError):
            pass

    def _flip_fullscreen_setting(self):
        allow = not self._fullscreen_allowed()
        if hasattr(self, "fs_var"):
            self.fs_var.set(allow)
        self._toggle_fullscreen()

    def _toggle_auto_moving_proxy(self):
        """Settings → 'Follow a moving proxy' checkbox. Saved immediately
        when 'Remember settings' is on (like every other toggle); while a
        session runs the change is noted, because the value is collected
        again on the next Start."""
        enable = bool(self.mvproxy_var.get())
        self.cfg.auto_moving_proxy = enable
        self._cfg_save("Follow a moving proxy")
        if self.running:
            self.log.info(
                "Follow a moving proxy %s — applies from the next Start."
                % ("ON" if enable else "OFF"))

    def _toggle_env_proxy(self):
        """Settings → 'Route CLI tools too' checkbox. Applies RIGHT AWAY:
        while the proxy is running the env entries are set/cleared at once;
        when stopped, the choice is just remembered (Start applies it).
        ADAPTIVE: a variable another tool already set is preserved and the
        free one is still routed; only when BOTH are foreign does nothing
        get routed, and the log says exactly which values stayed."""
        enable = bool(self.envproxy_var.get())
        prev = bool(self.cfg.env_proxy)
        self.cfg.env_proxy = enable
        _sys_bypass = winproxy.env_system_bypass()
        if enable and self.running:
            ok, detail = winproxy.set_user_env_proxy(
                self.cfg.port, excluded=_cli_env_excluded(self.cfg),
                system_bypass=_sys_bypass)
            if ok:
                _armed_at = time.time()
                self._cfg_save()
                _partial = "kept another tool's" in detail
                self.log.ok(
                    ("CLI-tool routing PARTLY ON — " if _partial
                     else "CLI-tool routing ON — ")
                    + "git/curl/pip/npm and friends connect through HookIP "
                    "for the variables below (newly started processes; "
                    "already-running shells keep their old environment). "
                    + detail
                    + (" (the kept variable still sends that traffic to "
                       "the other tool's proxy - turn this setting off if "
                       "you want that tool's routing everywhere)"
                       if _partial else ""))
                self._warn_stale_cli_processes(_armed_at)
            else:
                self.cfg.env_proxy = prev
                self.envproxy_var.set(prev)
                self.log.warn("Could not enable CLI-tool routing: " + detail)
            return
        if not enable and self.running:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=_cli_env_excluded(self.cfg),
                system_bypass=_sys_bypass)
            self._cfg_save()
            if cleared:
                self.log.ok("CLI-tool routing OFF — environment entries "
                            "removed (" + detail + ").")
            else:
                self.log.info("CLI-tool routing OFF — nothing to remove ("
                              + detail + ").")
            return
        self._cfg_save()
        if enable:
            self.log.ok("CLI-tool routing remembered — it takes effect on "
                        "the next Start.")
        else:
            self.log.info("CLI-tool routing remembered OFF.")

    def _sync_autostart_on_launch(self):
        """Repair the Run entry if it drifted: the saved preference says ON
        but the registry entry is missing or points at a stale command
        (policy cleanup, exe moved). Runs in a worker thread — registry I/O
        must stay off the Tk UI thread. Never raises."""
        def _repair():
            try:
                pref = bool(getattr(self, "_autostart_pref", False))
                if not pref:
                    return
                want = winproxy.autostart_command()
                cur = winproxy.get_autostart_command()
                if cur == want:
                    return
                missing = not bool(cur)
                # TWO STARTUP CONFLICTS ARE REPORTED, NOT SILENTLY REPAIRED:
                # 1. the entry names ANOTHER copy - it was written by
                #    whichever copy was running when the box was ticked, so
                #    after an update the logon starts the OLD exe (the
                #    "wrong version after a restart" report). Repairing
                #    alone just hides the fight: the old copy starts at the
                #    next logon and repoints it straight back.
                # 2. a SECOND Run/RunOnce value starts another HookIP.exe:
                #    two instances, two versions, one refusing the other.
                elsewhere = winproxy.autostart_points_elsewhere(cur)
                problems = winproxy.launch_problems(cur) if cur else []
                dupes = winproxy.dupe_run_entries()
                ok, _detail = winproxy.set_autostart(True)
                if not ok:
                    return
                if missing:
                    self._ui_queue.put(("autostart_repaired", ()))
                if elsewhere:
                    self._ui_queue.put(("autostart_elsewhere", (cur,)))
                for what in problems:
                    self._ui_queue.put(("autostart_problem", (what,)))
                if dupes:
                    self._ui_queue.put(("autostart_dupes", (dupes,)))
            except Exception:      # noqa: BLE001 — a repair must never kill startup
                pass
        threading.Thread(target=_repair, daemon=True).start()

    def check_updates(self, manual=False):
        if getattr(self, "_update_running", False):
            self.log.info("Update check already running.")
            return
        self._update_running = True
        # Generation token: a timed-out worker may finish AFTER a new check
        # started. Its late result must not overwrite the new check or clear
        # its running flag.
        self._update_gen = getattr(self, "_update_gen", 0) + 1
        self._update_manual = manual
        # update_label/_dl_btn live in the LAZY Settings tab — a check
        # started before it is ever opened (tray 'Check for updates',
        # the header pill) used to raise AttributeError here and die
        # BEFORE the worker started: the click silently did nothing.
        # Build the tab (cheap, one-time) so the result has somewhere
        # to land.
        try:
            self._ensure_settings_built()
        except Exception:          # noqa: BLE001 — a failed build must not
            pass                    # stop the CHECK itself
        try:
            self.update_label.configure(text="checking…", fg=MUTED)
        except (tk.TclError, RuntimeError, AttributeError):
            # a check racing the window's destruction (tray-menu click while
            # the app closes), or a failed Settings-tab build, must not
            # crash the caller — the check itself still runs
            pass
        # WATCHDOG: a blocked DNS lookup / wedged TLS read can outlive the
        # worker's 20 s internal deadline (a resolver call is not bounded by
        # urllib's socket timeout). Without this the label stayed on
        # "checking…" forever and every later click said "already running".
        # exactly ONE watchdog per check: each click used to arm another
        # timer, so a later check could be failed by a STALE timer from an
        # earlier one. Cancel the previous id before re-arming.
        try:
            _prev_to = getattr(self, "_update_timeout_aid", None)
            if _prev_to is not None:
                self.root.after_cancel(_prev_to)
            self._update_timeout_aid = self.root.after(
                25000, self._update_timeout)
        except (tk.TclError, RuntimeError, AttributeError, ValueError):
            pass
        try:
            threading.Thread(target=self._update_worker, daemon=True).start()
        except RuntimeError as exc:
            # 'can't start new thread': without this, the flag stayed True
            # forever (same stuck-'already running' trap as a worker death)
            self._update_running = False
            # the watchdog armed above belongs to a check that never
            # started — cancel it so it cannot fail a later one
            try:
                _aid = getattr(self, "_update_timeout_aid", None)
                if _aid is not None:
                    self.root.after_cancel(_aid)
            except (tk.TclError, RuntimeError, AttributeError, ValueError):
                pass
            self._update_timeout_aid = None
            try:
                self.update_label.configure(text="check failed (no thread)",
                                            fg=MUTED)
            except (tk.TclError, RuntimeError, AttributeError):
                pass
            self.log.error(f"Update check could not start: {exc}")

    def _update_timeout(self):
        """Main-thread watchdog: never leave the Updates row on 'checking…'
        when a resolver or proxy connection wedges past the worker deadline.
        A late worker result still wins (it sets _update_running False and
        updates the label normally)."""
        self._update_timeout_aid = None
        if not getattr(self, "_update_running", False):
            return
        self._update_running = False
        try:
            self.update_label.configure(
                text="update check timed out — try again", fg=MUTED)
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        try:
            self.update_pill.configure(text="", fg=MUTED)
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        try:
            self.log.warn("Update check timed out after 25 s — the update "
                          "host or the local proxy did not answer. Try again; "
                          "the network check itself is unchanged.")
        except Exception:   # noqa: BLE001 — watchdog must never raise
            pass

    def _update_worker(self):
        """Fast failure shell around the network worker.

        The worker body catches expected network errors, but an unexpected
        exception used to leave "checking…" until the 25 s watchdog. Report
        an immediate failure (and never clear a newer generation).
        """
        _gen = getattr(self, "_update_gen", 0)
        # Tests and integrations sometimes provide a duck-typed app whose
        # worker body is the real implementation; fall back to the class
        # method when the attribute is absent.
        _impl = getattr(self, "_update_worker_impl", None)
        try:
            if _impl is None:
                App._update_worker_impl(self)
            else:
                _impl()
        except Exception as exc:  # noqa: BLE001 — a worker fault is a UI result
            if _gen == getattr(self, "_update_gen", 0):
                try:
                    self.log.error(f"Update check failed unexpectedly: "
                                   f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
                try:
                    self._ui_queue.put((
                        "update",
                        (None, None, True, None, None, False, None, 0, None)))
                except Exception:
                    pass
        finally:
            # Age-safe net; the impl also clears on its own normal path.
            if _gen == getattr(self, "_update_gen", 0):
                self._update_running = False

    def _update_worker_impl(self):
        winproxy.set_thread_description("hookip-update-check")
        _update_gen = getattr(self, "_update_gen", 0)
        # IMPORT GUARD: this block used to run BEFORE the worker's own
        # try/finally. A ModuleNotFoundError here (the release build once
        # excluded the stdlib 'email' module urllib.request needs) killed
        # the thread before _update_result could run and left
        # _update_running True forever — every later click answered
        # 'Update check already running.' Clear the flag and say why.
        try:
            import json as _json
            import urllib.request
            import urllib.error
        except Exception as exc: # noqa: BLE001 — packaging fault, not a check
            self._update_running = False
            self.log.error("Update check could not start: a needed "
                f"module is missing from this build ({type(exc).__name__}: {exc}). "
                "Reinstall HookIP from the Releases page.")
            try:
                self.update_label.configure(
                    text="check failed (missing module)", fg=MUTED)
            except (tk.TclError, RuntimeError, AttributeError):
                pass
            return
        latest, url, offline, asset, sha_asset, prerelease = (None, None, False,
                                                              None, None, False)
        body = None
        sha_pre = None           # checksum fetched at CHECK time (github.com,
                                 # API-rate-limit-proof) — a fallback source
        http_error = None          # HTTP status / 0 for a bad body — never
                                   # an 'offline' verdict (the network was
                                   # reachable enough to answer)

        deadline = time.monotonic() + 20.0  # whole check, not per request

        # CACHE-BUSTING HEADERS: a corporate/work proxy happily caches
        # `releases/latest` and the API JSON, so a check over a work
        # ETHERNET connection kept answering with a release from days ago
        # ("no new version") while the release page in a browser (a fresh
        # TLS connection, different cache key) showed the new one. Both
        # headers are the standard way to make an intermediary revalidate.
        _NO_CACHE = {"User-Agent": "HookIP-updater",
                     "Cache-Control": "no-cache, no-store",
                     "Pragma": "no-cache"}

        def fetch(req, timeout=10):
            # A blocked API + two fallbacks used to hold "checking…" for
            # ~30 s. Cap the WHOLE check, not just each socket read.
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise OSError("update-check deadline exceeded")
            timeout = min(timeout, remaining)
            # RESERVE BUDGET FOR THE FALLBACK: the primary attempt used to
            # be allowed the whole 10 s, so on a slow work proxy it ate the
            # budget and the redirect fallback (the one that works when
            # api.github.com is blocked) never ran - the check then
            # reported "unreachable" on a network where github.com itself
            # answers fine.
            if timeout >= 8.0:
                timeout = max(4.0, min(timeout, remaining * 0.5))
            # The system proxy may point at HookIP itself; if the request
            # fails mid-transition, retry DIRECT (no system proxy) so a
            # starting/stopping tunnel never fakes an 'offline' verdict.
            if isinstance(req, str):
                req = urllib.request.Request(req, headers=dict(_NO_CACHE))
            try:
                return _check_final_url(
                    urllib.request.urlopen(req, timeout=timeout),
                    "update check")
            except urllib.error.HTTPError as exc:
                # 403/404/429 are ANSWERS, not proxy failures: retrying
                # direct doubled the request count on rate-limited networks
                # and made the 60/h limit run out twice as fast. 401/407/5xx
                # can be a broken local proxy path - one direct try.
                if exc.code in (403, 404, 429):
                    raise
            except OSError:
                pass
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise OSError("update-check deadline exceeded")
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}))
            return _check_final_url(
                opener.open(req, timeout=min(timeout, remaining)),
                "update check")

        def tag_checksum(tag):
            """github.com is NOT API-rate-limited: the tag's .sha256 release
            asset is a ~70-byte download that works even when the API
            returns 403. Returns (sha_hex, sha_url, exe_url) or None."""
            return _tag_checksum(self.UPDATE_REPO, tag, fetch)

        def redirect_fallback():
            """Some users cannot reach api.github.com at all (DNS/TLS
            filtering or the unauthenticated 60 req/h rate limit eaten by
            a shared NAT). github.com's releases/latest redirect is
            separate infrastructure and usually still reachable."""
            try:
                req2 = urllib.request.Request(
                    f"https://github.com/{self.UPDATE_REPO}/releases/latest",
                    headers=dict(_NO_CACHE))
                with fetch(req2) as r2:
                    final = r2.geturl()
                    if "/tag/" not in final:
                        # NO releases at all: the redirect lands on the
                        # plain releases page — the old rsplit returned
                        # the WHOLE URL as the 'tag', producing a bogus
                        # verdict ('build ahead of GitHub' against a
                        # version string that was actually a URL)
                        return None
                    tag = final.rsplit("/tag/", 1)[-1]
                    if tag and "/" not in tag and tag != "latest":
                        return tag
            except (OSError, ValueError):
                pass
            return None

        try:
            req = urllib.request.Request(
                f"https://api.github.com/repos/{self.UPDATE_REPO}/releases/latest",
                headers={**_NO_CACHE,
                         "Accept": "application/vnd.github+json"})
            with fetch(req) as r:
                data = _json.loads(r.read().decode("utf-8"))
                latest = data.get("tag_name", "")
                url = data.get("html_url") or \
                    f"https://github.com/{self.UPDATE_REPO}/releases"
                prerelease = bool(data.get("prerelease"))
                body = data.get("body") or None
                if not _trusted_update_url(url):
                    # the page the user is sent to: never a foreign host
                    url = f"https://github.com/{self.UPDATE_REPO}/releases"
                # PERFORMANCE: a checksum prefetch is only useful when a
                # newer exe can be downloaded. An up-to-date check now
                # makes ONE API request instead of an extra .sha256 GET.
                # ASK THE ONE RULE, NOT A SECOND COMPARISON. This read
                # `_ver_key(latest) > _ver_key(__version__)`, which folds in
                # the -dev channel tiebreaker: for a `1.2.21-dev` local build
                # a newer stable `v1.3.0` compared EQUAL on the numeric quad
                # and the extra component pushed it FALSE at the "tie", so
                # the prefetch silently never ran on exactly the machines the
                # fallback checksum paths exist for. _update_rule is the only
                # place allowed to decide (rule 8), and any verdict except
                # "no update" means a download is possible.
                remote_newer = App._update_rule(
                    latest, bool(data.get("prerelease")),
                    manual=False, test_build=_test_build()) in (
                        "update", "test", "prerelease")
                import platform
                # ARCH-CORRECT ASSET: picking "the first .exe" handed ARM64 users
                # the x64 build (and x64 users an ARM64 one) when a release
                # carried both; the new app then died at launch and the waiter
                # rolled back. The helper never returns a TEST build.
                asset = _pick_update_asset(data.get("assets") or [],
                platform.machine())
                for a in data.get("assets") or []:
                    nm = str(a.get("name", "")).lower()
                    # an asset URL off GitHub's domains (or plain http) is
                    # skipped, never downloaded: fail-closed to the
                    # Releases page like a missing checksum
                    if not _trusted_update_url(a.get("browser_download_url")):
                        continue
                    if nm.endswith(".sha256") and not sha_asset:
                        sha_asset = a.get("browser_download_url")
                # PAIRING GUARD: the exe and the checksum must describe the
                # SAME file. A mixed asset set used to pair HookIP.exe with
                # HookIP_x64.exe.sha256 — the download verified against the
                # wrong hash and a GOOD file was deleted as a mismatch.
                if asset and sha_asset and \
                        _dl_stem(asset) != _dl_stem(sha_asset):
                    # Match the CHECKSUM to the architecture-correct
                    # exe. The old guard did it the other way round (exe
                    # matching the first .sha256), which could replace an
                    # x64 pick with the ARM64 asset on a release carrying
                    # both - the new app then could not start. Never swap
                    # the chosen exe for a different arch; if no checksum
                    # describes it, offer no one-click download.
                    match = next(
                        (a.get("browser_download_url")
                         for a in data.get("assets") or []
                         if str(a.get("name", "")).lower().endswith(
                             ".sha256")
                         and _dl_stem(a.get("browser_download_url", ""))
                         == _dl_stem(asset)),
                        None)
                    if match:
                        sha_asset = match
                    else:
                        # fail closed: no exe is offered without ITS
                        # checksum. Keep the (foreign) sha URL so the
                        # download-time sources are not re-probed with a
                        # mismatched pair.
                        asset = None
                    # no exe matching the published checksum -> no one-click
                    # download at all (fail-closed; the Releases page works)
                if not sha_asset and latest and remote_newer:
                    # notes of some releases carry no sha256 — probe the
                    # asset directly so the download can always verify
                    found = tag_checksum(latest)
                    if found:
                        sha_pre, sha_asset, probed_exe = found
                        if asset is None or \
                                _dl_stem(asset) != _dl_stem(sha_asset):
                            # keep the exe/sha a matching pair: the probe's
                            # exe URL is derived from the .sha256 name, so
                            # it always matches the checksum we fetched
                            asset = probed_exe
                if sha_asset and not sha_pre and remote_newer and asset:
                    # CACHE THE CHECKSUM AT CHECK TIME on the normal path
                    # too. The old code only filled sha_pre on the
                    # rate-limited/offline fallback paths — when the API
                    # worked, the download-time checksum had exactly ONE
                    # live source (the .sha256 asset fetch), and one
                    # transient objects.githubusercontent.com failure
                    # refused the whole download. This is a ~70-byte GET
                    # via the same proxy→direct fetch; a failed or
                    # non-hex answer leaves sha_pre None (strict parse).
                    try:
                        with fetch(sha_asset, timeout=10) as sr:
                            sha_pre = _parse_sha_file(
                                sr.read(512).decode("utf-8", "replace"))
                    except (OSError, urllib.error.URLError, ValueError):
                        sha_pre = None
        except urllib.error.HTTPError as exc:
            offline = exc.code in (403, 429, 500, 502, 503)
            http_error = exc.code   # NOT 'offline': the network answered
            # EVERY API answer that produced no release info gets the
            # redirect fallback — not just 404. A rate-limited 403 or a
            # transient 5xx used to stop here, so the label said
            # 'check failed (HTTP 403)' even though github.com's
            # releases/latest (different infrastructure, no API limit)
            # could still name the newest tag.
            if latest is None:
                tag = redirect_fallback()
                if tag:
                    # the redirect fallback succeeded — we are NOT offline.
                    # github.com is not API-rate-limited: probe the tag's
                    # .sha256 asset so the download still has a checksum
                    # source (the API assets list is unavailable here —
                    # without this the download used to be REFUSED with
                    # 'no checksum could be obtained' on rate-limited
                    # networks even though the checksum was one GET away)
                    latest, url, offline = (tag,
                        f"https://github.com/{self.UPDATE_REPO}/releases/tag/{tag}",
                        False)
                    prerelease = "-" in tag
                    found = (tag_checksum(tag)
                             if App._ver_key(tag) > App._ver_key(__version__)
                             else None)
                    if found:
                        sha_pre, sha_asset, asset = found
        except OSError:
            # api.github.com unreachable for this user (DNS/TLS filtering,
            # timeouts): the redirect form lives on other infrastructure —
            # try it before declaring offline (it used to give up here,
            # leaving users 'offline' forever on api-blocked networks)
            tag = redirect_fallback()
            if tag:
                latest, url, offline = (tag,
                    f"https://github.com/{self.UPDATE_REPO}/releases/tag/{tag}",
                    False)
                prerelease = "-" in tag
                found = (tag_checksum(tag)
                         if App._ver_key(tag) > App._ver_key(__version__)
                         else None)
                if found:
                    sha_pre, sha_asset, asset = found
            else:
                offline = True
        except ValueError:
            # malformed API response must not kill the worker (it used to
            # leave the update check permanently stuck on 'already running')
            offline = True
            http_error = 0          # bad response, not offline
        try:
            if _update_gen != getattr(self, "_update_gen", 0):
                return
            self._ui_queue.put(("update", (latest, url, offline, asset, sha_asset,
                                           prerelease, body, http_error, sha_pre)))
        finally:
            # an unexpected exception ANYWHERE in the worker (memory error,
            # a fault in a fallback path) must never leave _update_running
            # stuck True — every future check would say 'already running'
            # and the pill would sit on 'checking…' until the app restarts.
            # _update_result clears it too; this is the worker-side net.
            # Only the CURRENT generation may clear the flag: an old
            # timed-out worker must not unlock/overwrite a new check.
            if _update_gen == getattr(self, "_update_gen", 0):
                self._update_running = False

    @staticmethod
    def _ver_tuple(s):
        """Numeric compare that tolerates pre-release AND build-ID suffixes:
        'v1.2.0-beta' and '1.2.0+build.42' both compare as (1, 2, 0).
        (The old parser crashed on '+' and returned (0,), which made any
        build-ID build look OLDER than the release and offered a
        downgrade.) Unparseable -> (0,) so it never claims newer."""
        try:
            core = str(s).strip().lstrip("vV").split("+", 1)[0].split("-", 1)[0]
            # up to FOUR components: v1.2.20.150 is a real release tag
            # (build 150 of 1.2.20) and must compare NEWER than 1.2.20
            # — truncating to three made the updater say 'up to date'
            # forever.
            parts = [int(p) for p in core.split(".")[:4] if p.strip().isdigit()]
            if not parts:
                return (0,)
            if len(parts) < 3:
                parts += [0] * (3 - len(parts))
            return tuple(parts)
        except ValueError:
            return (0,)

    @staticmethod
    def _ver_key(s):
        """Version ordering INCLUDING the channel: a -dev build sorts
        BELOW its own release (1.2.21-dev < 1.2.21) so the updater
        never offers a pointless downgrade to the stable tag of the
        same number."""
        t = App._ver_tuple(s)
        if t == (0,):
            return t
        return t + (0 if "-dev" in str(s).lower() else 1,)

    @staticmethod
    def _update_rule(latest, prerelease, manual=False, test_build=False):
        """CUSTOM UPDATE RULE - the ONE decision the UI and tests share.

        Returns one of:
          none        no release info at all
          ahead       this build is newer than the published tag (no downgrade)
          current     same numeric version (up to date, even for pre-release)
          prerelease  newer PRE-RELEASE and this is an automatic check
          test        newer release, but this is the TEST build (no self-update)
          update      newer release and a one-click update is allowed

        Version ordering is the numeric quad only (+build ignored, -suffix
        ignored): a tag's channel never makes an OLDER number look newer.
        The -dev suffix is handled by _ver_key for list ordering; the install
        decision must compare the published tag to the installed exe, not to
        whichever channel happened to be checked in.
        """
        if not latest:
            return "none"
        remote = App._ver_tuple(latest)
        local = App._ver_tuple(__version__)
        if remote < local:
            return "ahead"
        if remote == local:
            return "current"
        if prerelease and not manual:
            return "prerelease"
        if test_build:
            return "test"
        return "update"

    def _update_result(self, latest, url, offline=False, asset=None,
                       sha_asset=None, prerelease=False, body=None,
                       http_error=None, sha_pre=None):
        self._update_running = False
        # the watchdog for THIS check is done; a stale one must not fail a
        # future check
        try:
            _aid = getattr(self, "_update_timeout_aid", None)
            if _aid is not None:
                self.root.after_cancel(_aid)
                self._update_timeout_aid = None
        except (tk.TclError, RuntimeError, AttributeError, ValueError):
            self._update_timeout_aid = None
        # A failed lazy Settings build leaves no update_label. The result
        # must still be logged, not raise AttributeError out of _pump_ui
        # (which left the header/label stuck on checking…).
        if not hasattr(self, "update_label"):
            try:
                self.log.warn("Update check finished, but the Settings tab "
                              "could not be built; open it and retry.")
            except Exception:   # noqa: BLE001
                pass
            return
        # checksum obtained at CHECK time (github.com, rate-limit-proof):
        # a fallback source when the .sha256 asset cannot be fetched at
        # DOWNLOAD time (same origin, fetched minutes earlier).
        # GUARDED like the newer-release block below: _update_sha_pre is
        # a LIVE verification source for an in-flight download — over-
        # writing it mid-download (even with None on an offline check)
        # corrupts that download's checksum chain.
        if not bool(getattr(self, "_downloading", False)):
            self._update_sha_pre = sha_pre
        # a running download OWNS the download button: a concurrent
        # 'Check for updates' used to rebind it to '⬇ Download' (or hide
        # it) mid-download — and a second download then corrupted the
        # first through the same .part file
        dl_locked = bool(getattr(self, "_downloading", False))

        def _drop_binding():
            """No downloadable release state may survive a check that did
            not find a newer, usable pair — a stale button from a previous
            check would download the OLD exe."""
            if dl_locked:
                return
            self._update_asset_url = None
            self._update_sha_url = None
            self._update_body = None
            self._pending_ver = None

        try:
            if not latest:
                stamp = time.strftime(" · checked %H:%M")
                if offline and http_error is not None:
                    # FALSE-POSITIVE FIX: an HTTP answer means the network
                    # is UP — 403/429/5xx and malformed bodies are not
                    # 'offline'. Say what actually happened.
                    why = (f"HTTP {http_error}" if http_error
                           else "bad response")
                    self.update_label.configure(
                        text=f"update check failed ({why}) — will retry" + stamp,
                        fg=MUTED)
                    self.log.debug(f"Update check failed ({why}); "
                                   "will re-check in 30 min.")
                elif offline:
                    self.update_label.configure(
                        text="offline — will re-check later" + stamp, fg=MUTED)
                    self.log.debug("Update check: no reachable release info "
                                   "(offline).")
                else:
                    self.update_label.configure(
                        text="private repo — works once public" + stamp, fg=MUTED)
                    self.log.debug("Update check: no reachable release info "
                                   "(private repo).")
                self.update_pill.configure(text="", fg=MUTED)
                _drop_binding()
                if not dl_locked:
                    self._dl_btn.pack_forget()
                # MANUAL-ONLY updates: no automatic re-check timers (the
                # user checks again themselves when they want to)
                return
            self._update_url = url
            decision = App._update_rule(
                latest, prerelease,
                manual=bool(getattr(self, "_update_manual", False)),
                test_build=_test_build())
            if decision == "ahead":
                # this build is NEWER than anything published — a local
                # build ID not uploaded to GitHub yet. Never offer a
                # downgrade; say so plainly and stay quiet until the
                # release catches up.
                self.update_label.configure(
                    text=f"build ahead of GitHub (v{__version__} > {latest})",
                    fg=MUTED)
                self.update_pill.configure(
                    text=f"✓ v{__version__} — not published yet", fg=MUTED)
                _drop_binding()
                if not dl_locked:
                    self._dl_btn.pack_forget()
                self.log.ok(
                    f"Update check: this build (v{__version__}"
                    + (f" build {__build_id__}" if __build_id__ else "")
                    + f") is newer than the latest GitHub release ({latest}) "
                    "— nothing to update until it is published.")
            elif decision == "prerelease":
                # pre-release builds (v1.2.0-beta) are opt-in: automatic
                # checks stay on the stable channel and only mention them;
                # a MANUAL check offers the download. A pre-release whose
                # version EQUALS the installed one falls through to
                # 'up to date' below instead of claiming a release exists.
                self.update_label.configure(
                    text=f"pre-release {latest} exists — stable stays installed",
                    fg=MUTED)
                self.update_pill.configure(text=f"✓ v{__version__}", fg=MUTED)
                _drop_binding()
                if not dl_locked:
                    self._dl_btn.pack_forget()
            elif decision in ("update", "test"):
                self.update_label.configure(text=f"update available: {latest}", fg=WARN)
                self.update_pill.configure(text=f"⬆ {latest} — click to update", fg=WARN)
                self.log.ok(f"Update available: {latest} — you are on v{__version__}.")
                # toast ONCE per version per session: an exe left in the
                # tray for days re-checked every 12 h and re-toasted the
                # SAME 'update available' — dozens of identical
                # notifications while the user is asleep. The pill and
                # label still show the state on every check.
                if latest not in getattr(self, "_update_toasted", set()):
                    self._update_toasted = {latest}
                    notify.notify("HookIP update available",
                                  f"{latest} is out (you have v{__version__}). "
                                  "Click the banner in the app to get it.",
                                  timeout_s=12)
                if _test_build():
                    # a TEST build must not self-update: the frozen install
                    # path renames the RUNNING exe away and gives the
                    # download its exact NAME — the stable release would
                    # end up running as 'HookIP-Test_x64.exe' (blue-icon
                    # exe carrying the [TEST] title marker). Test builds
                    # get the Releases-page pointer instead.
                    self.log.ok(
                        f"Update available ({latest}) — this is a TEST "
                        "build, so it does not self-update. Install from "
                        "the Releases page to switch to the stable build.")
                    self._update_asset_url = None
                elif asset:
                    # one-click download straight from the release (public
                    # repo). GUARDED against a running download: a
                    # concurrent re-check used to rebind the checksum
                    # sources MID-DOWNLOAD — the in-flight file was then
                    # verified against the NEW release's checksum and a
                    # GOOD download was deleted as a false mismatch. The
                    # button was already guarded; the state was not.
                    if not dl_locked:
                        self._update_asset_url = asset
                        self._update_sha_url = sha_asset
                        self._update_body = body
                        self._update_sha_pre = sha_pre
                        self._pending_ver = latest
                        _set_state(self._dl_btn, "normal",
                                   text=f"⬇ Download {latest}")
                        self._dl_btn.pack(side="left", padx=(10, 0))
                        self.log.info("A one-click download is available in "
                                      "Settings → Updates.")
                    else:
                        # a download is in flight: leave its state alone,
                        # the button is owned by the download anyway
                        self.log.debug(
                            f"{latest} seen while a download is running — "
                            "its checksum sources stay untouched.")
                else:
                    # A newer release exists but NO usable exe+checksum
                    # pair was published (fail-closed pairing). A STALE
                    # asset binding from a previous check used to survive
                    # here: the button kept pointing at the OLD release
                    # while the pill said the new one — clicking it
                    # downloaded the OLD version. Clear the binding.
                    if not dl_locked:
                        self._update_asset_url = None
                        self._update_sha_url = None
                        self._update_body = None
                        self._pending_ver = None
                        self._dl_btn.pack_forget()
                    self.log.info(
                        f"{latest} is out, but its release carries no "
                        "usable exe+checksum pair — install it from "
                        "the Releases page.")
                if getattr(self, "_update_manual", False):
                    pr = "\n(This is a pre-release build.)" if prerelease else ""
                    if messagebox.askyesno(
                            APP_NAME,
                            f"HookIP {latest} is available\n(you have "
                            f"v{__version__}).{pr}\n\nOpen the Releases page?"):
                        _open_release_page(url, self.UPDATE_REPO)
            else:
                self.update_label.configure(text=f"up to date (v{__version__})", fg=OK)
                self.update_pill.configure(text=f"✓ v{__version__}", fg=MUTED)
                if not dl_locked:
                    self._dl_btn.pack_forget()
                    # nothing to update: no stale binding may survive either
                    # (a later manual path must never download the old exe)
                    self._update_asset_url = None
                    self._update_sha_url = None
                    self._update_body = None
                    self._pending_ver = None
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        # MANUAL-ONLY updates: the worker never schedules its own re-check.

    def _download_update(self):
        url = getattr(self, "_update_asset_url", None)
        if not url:
            return
        if _test_build():
            # belt and braces: test builds never get the button (see
            # _update_result), but a stale URL from a pre-update check
            # must not self-update the test exe either
            self.log.warn("This is a TEST build — updates are not "
                          "installed from here. Use the Releases page.")
            return
        if getattr(self, "_downloading", False):
            self.log.info("A download is already running — it owns the "
                          "button until it finishes.")
            return
        self._downloading = True
        try:
            _set_state(self._dl_btn, "disabled",
                       text="downloading… 0.0 MB")
        except tk.TclError:
            pass
        try:
            threading.Thread(target=self._download_worker, args=(url,),
                             daemon=True).start()
        except RuntimeError as exc:
            # 'can't start new thread' on a loaded low-end machine: the
            # flag used to stay True forever — the button stuck on
            # 'downloading…' with no dl_done ever arriving
            self._downloading = False
            self.log.error(f"Update download could not start: {exc}")
            try:
                _set_state(self._dl_btn, "normal", text="⬇ Download")
            except tk.TclError:
                pass

    def _dl_progress(self, mb, note=""):
        """Worker-thread safe: route through the UI queue."""
        self._ui_queue.put(("dl_progress", (mb, note)))

    def _download_worker(self, url):
        winproxy.set_thread_description("hookip-update-download")
        import hashlib
        import urllib.request
        import urllib.error
        # the same cache-busting rule as the check: a work proxy that caches
        # a release asset would serve the PREVIOUS build for a new tag
        _DL_HEADERS = {"User-Agent": "HookIP-updater",
                       "Cache-Control": "no-cache, no-store",
                       "Pragma": "no-cache"}

        def fetch(u, timeout=30, deadline=None, what="asset"):
            # GITHUB ONLY: via the system proxy (our own tunnel), then
            # direct. No third-party mirrors — every byte of the update
            # and of the checksum must come from the same trusted host.
            last = None
            if deadline and time.monotonic() > deadline:
                raise OSError(f"download budget exhausted before {what}")
            for attempt in (0, 1):         # 0 = via system proxy, 1 = direct
                try:
                    if attempt == 1:
                        opener = urllib.request.build_opener(
                            urllib.request.ProxyHandler({}))
                        return _check_final_url(opener.open(
                            urllib.request.Request(u, headers=_DL_HEADERS),
                            timeout=timeout), what)
                    return _check_final_url(urllib.request.urlopen(
                        urllib.request.Request(u, headers=_DL_HEADERS),
                        timeout=timeout), what)
                except (OSError, urllib.error.URLError) as exc:
                    last = exc
            raise OSError(f"GitHub unreachable for {what} ({last})")

        body_sha256 = lambda: _sha_from_notes(
            getattr(self, "_update_body", ""))

        # Destination: the exe's OWN directory when frozen — the install
        # step then renames the RUNNING exe to .old and takes its exact
        # name, so the updated app is the SAME FILE the user knows, with
        # no manual run of a differently named file. (Downloading into
        # %TEMP%-style dirs or Downloads left a second HookIP install.)
        frozen = bool(getattr(sys, "frozen", False))
        dest_dir = None
        if frozen:
            # the exe's own folder keeps the same-file update story, but
            # Program Files is NOT writable for a standard user — probe
            # writability once and fall back to Downloads instead of
            # failing the whole download with no alternative
            cand = os.path.dirname(os.path.abspath(sys.executable))
            try:
                probe = os.path.join(cand, ".hookip_write_probe")
                with open(probe, "w") as pf:
                    pf.write("x")
                os.remove(probe)
                dest_dir = cand
            except OSError:
                pass
        if dest_dir is None:
            dest_dir = os.path.join(os.path.expanduser("~"), "Downloads")
        dest_name = ("HookIP.exe.new" if frozen else
                     f"HookIP_{getattr(self, '_pending_ver', 'update').lstrip('v')}.exe")
        tmp = dest = None
        try:
            os.makedirs(dest_dir, exist_ok=True)
            dest = os.path.join(dest_dir, dest_name)
            # STALE .part CLEANUP: a download interrupted by exit/power loss
            # left HookIP.exe.new.partNNNN next to the real exe forever (the
            # single-instance mutex guarantees no OTHER download is running
            # in this directory — every part file still here is dead).
            try:
                for stale in os.listdir(dest_dir):
                    if stale.startswith(dest_name + ".part"):
                        try:
                            os.remove(os.path.join(dest_dir, stale))
                        except OSError:
                            pass
            except OSError:
                pass
            # UNIQUE per download: two concurrent downloads used to write
            # the SAME .part file and corrupt each other
            tmp = dest + f".part{os.getpid()}.{threading.get_ident()}"
            data = bytearray()   # += on bytes copies the whole buffer
                                 # each chunk (quadratic on big downloads)
            deadline = time.monotonic() + 15 * 60   # overall download budget
            last_progress = 0.0
            with fetch(url, timeout=30, deadline=deadline) as r:
                # read INSIDE the chosen connection with a no-data watchdog:
                # the socket timeout (30 s) covers a fully stalled read, and
                # the wall-clock deadline covers a TRICKLING stream that
                # never EOFs (VM NAT networks do this) — the old loop lived
                # OUTSIDE the mirror selection, so a bad connection was
                # stuck forever with no failover and no progress display
                last_data = time.monotonic()
                while True:
                    if time.monotonic() > deadline:
                        raise OSError("download exceeded the 15-minute budget")
                    if time.monotonic() - last_data > 45:
                        raise OSError("no data for 45 s — connection stalled")
                    try:
                        chunk = r.read(65536)
                    except (socket.timeout, TimeoutError) as exc:
                        raise OSError(f"read timed out (stalled): {exc}") from exc
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 1_073_741_824:   # 1 GiB hard cap: a real
                        # release is ~14 MB; a compromised/misbehaving host
                        # streaming junk must not OOM the process BEFORE the
                        # checksum (the only defense) ever runs
                        raise OSError(
                            f"update download exceeded 1 GiB — refused "
                            f"({len(data) // 1_048_576} MB received)")
                    last_data = time.monotonic()
                    # (bytearray += bytes appends in place — no copy)
                    if len(data) - last_progress >= 1_000_000:
                        last_progress = len(data)
                        self._dl_progress(len(data) / 1_000_000)
            self._dl_progress(len(data) / 1_000_000, "verifying…")
            # verify against a GitHub-published checksum — a corrupted
            # download is deleted, not left behind to be run by mistake.
            # FAIL CLOSED once a checksum is published: if no source can
            # produce one, the download is refused rather than saved
            # unverified. Sources in order of trust: the .sha256 release
            # asset (via GitHub, then via the same mirrors), then the
            # sha256 printed in the release notes (github.com server side,
            # immune to asset-CDN blocks).
            expected = None
            sha_src = None                # which source produced `expected`
            sha_url = getattr(self, "_update_sha_url", None)
            if sha_url:
                try:
                    with fetch(sha_url, timeout=15, what="checksum") as sr:
                        txt = sr.read(512).decode("utf-8", "replace")
                    # STRICT hex validation INSIDE the parser: an HTML
                    # error page must never become the 'expected' hash
                    # (that would fail every genuine download with a
                    # nonsense mismatch)
                    expected = _parse_sha_file(txt)
                    if expected:
                        sha_src = "the release's .sha256 asset"
                except (OSError, urllib.error.URLError):
                    expected = None
            if expected is None:
                expected = getattr(self, "_update_sha_pre", None)
                if expected:
                    sha_src = "the check-time fetch (github.com, not the "\
                              "rate-limited API)"
                    self.log.info("Update checksum taken from the check-time "
                                  "fetch (asset unreachable right now).")
            if expected is None:
                expected = body_sha256()
                if expected:
                    sha_src = "the release notes"
                    self.log.info("Update checksum taken from the release "
                                  "notes (asset CDN unreachable).")
            if expected is None:
                # LAST source: re-probe the .sha256 asset for this tag
                # straight from github.com at DOWNLOAD time. The check-time
                # fetch and the notes may both predate a transient CDN
                # failure that has already healed — one more cheap GET
                # before refusing a 14 MB download.
                dl_tag = (getattr(self, "_pending_ver", None)
                          or (url.rsplit("/tag/", 1)[-1].split("/")[0]
                              if "/tag/" in url else ""))
                if dl_tag:
                    try:
                        found = _tag_checksum(self.UPDATE_REPO, dl_tag, fetch)
                    except Exception:   # noqa: BLE001 — refusal, not crash
                        found = None
                    if found:
                        expected = found[0]
                        sha_src = ("the release's .sha256 asset (re-probed "
                                   "at download time)")
                        self.log.info("Update checksum taken from a "
                                      "download-time re-probe of the "
                                      "release's .sha256 asset.")
            if expected is None:
                self.log.error(
                    "Update download REFUSED: no checksum could be "
                    "obtained for this release (the .sha256 asset, the "
                    "check-time fetch, the release notes and the "
                    "download-time re-probe all failed) — often "
                    "transient: retry, or install manually from the "
                    "Releases page.")
                # a 10-minute cooldown: a user (or a retry loop) hammering
                # Download used to stack dozens of identical toasts
                notify.notify(
                    "HookIP — update download failed",
                    "No checksum could be obtained for this release, so "
                    "the download was refused. Install manually from the "
                    "Releases page.", timeout_s=12, cooldown_s=600.0,
                    expiration_min=60)
                self._ui_queue.put(("dl_done", (False,)))
                return
            if expected:
                actual = hashlib.sha256(data).hexdigest()
                if actual != expected:
                    self.log.error(
                        f"Update download FAILED the checksum check "
                        f"({actual[:16]}… ≠ {expected[:16]}…) — the file was "
                        "deleted. Try again or download from the Releases page.")
                    notify.notify("HookIP — update download failed",
                                  "The downloaded file did not match its "
                                  "checksum and was deleted. Try again.",
                                  timeout_s=12, cooldown_s=600.0,
                                  expiration_min=60)
                    # re-enable the button too — the mismatch path used to
                    # leave it stuck on 'downloading…' forever
                    self._ui_queue.put(("dl_done", (False,)))
                    return
                # the label names the source that ACTUALLY produced the
                # hash (the old guess read the URL that existed, not the
                # source that answered — it said 'release checksum' even
                # when that fetch had failed and the check-time sha won)
                self.log.ok(f"Downloaded update verified against "
                            f"{sha_src or 'the published checksum'}.")
            with open(tmp, "wb") as fh:
                fh.write(data)
            # VERSION-RESOURCE GUARD: a release asset can be stale or
            # mislabelled under a newer tag (the exact 'wrong version'
            # update in the wild). The downloaded EXE's FileVersion must
            # equal the tag we checked; a mismatch is refused, never
            # installed. Gate on the real-binary size so the unit tests'
            # tiny fake payloads stay offline.
            _want = str(getattr(self, "_pending_ver", "") or "").strip()
            if frozen and len(data) > 5_000_000 and _want:
                _got = _windows_file_version(tmp)
                if _got and _version_quad(_got) != _version_quad(_want):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    self.log.error(
                        "Update download REFUSED: the file is version "
                        f"{_got} but the release tag says {_want.lstrip('v')}. "
                        "The release asset is stale/mislabelled; install "
                        "manually from the Releases page after the "
                        "maintainer re-uploads it.")
                    notify.notify(
                        "HookIP — update refused",
                        f"The downloaded file is version {_got}, not "
                        f"{_want.lstrip('v')}; it was deleted.",
                        timeout_s=15, cooldown_s=600.0, expiration_min=60)
                    self._ui_queue.put(("dl_done", (False,)))
                    return
            # ARCHITECTURE GUARD: a matching FileVersion is not enough if
            # the asset was built for the wrong CPU (x64 on an ARM64
            # machine or vice versa): the bootloader then dies after the
            # old exe was already renamed. Reject before os.replace.
            # Real releases are >5 MB; the unit tests' tiny payloads are
            # deliberately not parsed as PE files.
            if frozen and len(data) > 5_000_000:
                _arch_ok = _pe_arch_ok(tmp, platform.machine())
                if _arch_ok is False:
                    _got_mach = _pe_machine(tmp)
                    _got_arch = (_PE_ARCH.get(_got_mach, "foreign")
                                 if _got_mach is not None else "foreign")
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    self.log.error(
                        "Update download REFUSED: the asset is a "
                        f"{_got_arch} build, not {platform.machine()}. "
                        "The release asset is mislabelled; install the "
                        "correct architecture from the Releases page.")
                    notify.notify(
                        "HookIP — update refused",
                        "The downloaded update is built for a different "
                        "processor architecture; it was deleted.",
                        timeout_s=15, cooldown_s=600.0, expiration_min=60)
                    self._ui_queue.put(("dl_done", (False,)))
                    return
            os.replace(tmp, dest)   # atomic: the exe appears only when complete
            tmp = None              # moved — nothing to clean up
            self._downloaded_path = dest
            self._downloaded_ok = True
            self.log.ok(f"Update downloaded and verified: {dest}")
            self._ui_queue.put(("dl_done", (True,)))
        except OSError as exc:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            self.log.error(f"Update download failed: {exc} — use 'click to "
                           "update' to get it from the Releases page.")
            # same spam guard as the refusal/mismatch toasts: a retry loop
            # against a flaky network produced the identical toast each time
            notify.notify("HookIP — update download failed",
                          str(exc)[:140], timeout_s=12, cooldown_s=600.0,
                          expiration_min=60)
            self._ui_queue.put(("dl_done", (False,)))
        except Exception as exc:  # noqa: BLE001 — a download must never
                                  # die silently (the button stayed on
                                  # 'downloading…' forever if it did)
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            self.log.error(f"Update download crashed: "
                           f"{type(exc).__name__}: {exc}")
            self._ui_queue.put(("dl_done", (False,)))

    def _update_pill_click(self, _event=None):
        if getattr(self, "_update_url", None) and "⬆" in self.update_pill.cget("text"):
            _open_release_page(self._update_url, self.UPDATE_REPO)
        else:
            self.check_updates(manual=True)

    def _install_downloaded(self, auto=False):
        """Install a verified download.

        Frozen build: the RUNNING HookIP.exe is renamed to HookIP.exe.old
        (allowed while running), the verified download takes the SAME
        NAME, and a detached waiter relaunches HookIP.exe as soon as this
        process has fully exited (Wait-Process on our real PID — the old
        fixed `timeout /t 2` raced the single-instance mutex and could
        bounce the user to 'already running').

        Dev (python) build: the download is its own exe; starting it is
        the manual path (no renaming of python.exe)."""
        dest = getattr(self, "_downloaded_path", None)
        if not dest or not os.path.isfile(dest):
            if not auto:
                messagebox.showerror(
                    APP_NAME,
                    "The downloaded update file is gone —\n"
                    "download it again from Settings → Updates.")
            try:
                self._dl_btn.configure(
                    text=f"⬇ Download {self._pending_ver}"
                    if getattr(self, "_pending_ver", None) else "⬇ Download",
                    command=self._download_update)
            except tk.TclError:
                pass
            return
        if getattr(self, "_installing", False):
            return
        if not auto and not messagebox.askyesno(
                APP_NAME,
                f"Install the downloaded update now?\n\n{dest}\n\n"
                "HookIP will close, your internet settings will be "
                "restored, and the new version will start."):
            return
        self._installing = True
        try:
            _set_state(self._dl_btn, "disabled", text="installing…")
        except tk.TclError:
            pass

        frozen = bool(getattr(sys, "frozen", False))
        restart_path = os.path.abspath(sys.executable) if frozen else ""
        old_path = ""
        if frozen:
            # SAME-NAME replace when the exe folder is writable; otherwise
            # the NO-ADMIN fallback: leave the old copy intact and relaunch
            # the verified download from where it landed.
            exe = os.path.abspath(sys.executable)
            exe_dir = os.path.dirname(exe)
            dest = os.path.abspath(dest)
            dest_dir = os.path.dirname(dest)
            same_dir = os.path.normcase(dest_dir) == os.path.normcase(exe_dir)
            if not (same_dir and _dir_writable(exe_dir)):
                # Start-Process/ShellExecute will NOT launch a file with
                # the ".new" suffix (unknown file type); give the verified
                # download a real .exe name in its own folder first.
                new_dest = os.path.join(dest_dir, "HookIP_new.exe")
                try:
                    os.replace(dest, new_dest)
                    dest = new_dest
                except OSError:
                    pass
                exe_path = dest
                exe_dir = dest_dir
                self.log.warn(
                    "The update arrived, but this copy's folder cannot "
                    "be written (Program Files or another protected "
                    f"location). Starting the downloaded update from "
                    f"{dest} instead; the old copy stays at {exe} and "
                    "can be replaced manually if you want one file.")
                try:
                    notify.notify(
                        "HookIP — update started",
                        "The running copy cannot be replaced without "
                        "admin rights, so the new version is starting "
                        "from Downloads. The old copy is untouched.",
                        timeout_s=10)
                except Exception:
                    pass
            else:
                old = exe + ".old"
                swap_err = None
                swapped = False
                for _attempt in range(3):
                    try:
                        if os.path.exists(old):
                            os.remove(old)
                    except OSError:
                        pass
                    try:
                        os.replace(exe, old)
                        try:
                            os.replace(dest, exe)
                        except OSError:
                            # put the running exe back before retrying
                            try:
                                if not os.path.exists(exe):
                                    os.replace(old, exe)
                            except OSError:
                                pass
                            raise
                        swapped = True
                        break
                    except OSError as exc:
                        swap_err = exc
                        time.sleep(0.25)
                if not swapped:
                    self._installing = False
                    try:
                        if not os.path.exists(exe) and os.path.exists(old):
                            os.replace(old, exe)
                    except OSError:
                        pass
                    msg = (f"The update could not be swapped in:\n{swap_err}\n\n"
                           "The downloaded file is kept - install it manually "
                           "from the Releases page.")
                    if auto:
                        self.log.error(msg.replace("\n", " "))
                        notify.notify("HookIP — update install failed",
                                      str(swap_err)[:140], timeout_s=15)
                    else:
                        messagebox.showerror(APP_NAME, msg)
                    return
                old_path = old
                # Explorer icon cache flush (best effort)
                try:
                    import ctypes
                    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0,
                                                         None, None)
                except Exception:
                    pass
                exe_path = exe
        else:
            exe_path = dest
            exe_dir = os.path.dirname(dest)

        # detached waiter: waits for THIS process to fully exit (not a
        # fixed timeout that raced the single-instance mutex), then starts
        # the SAME exe under its real name — the old code assumed
        # 'HookIP.exe', which breaks any renamed/alternate exe name
        # PowerShell single-quoted strings escape a quote by DOUBLING it:
        # a path like C:\Users\O'Neil used to break the script and close
        # the app with NOTHING relaunched
        #
        # SELF-HEALING LAUNCH: the wild report showed the updated exe
        # dying in the PyInstaller bootloader — "Failed to load Python
        # DLL …python315.dll" — because the machine's antivirus deleted
        # the freshly extracted python315.dll. The old waiter then left
        # HookIP.exe = the broken file and the working version stranded
        # as HookIP.exe.old. The waiter now (1) retries the launch up to
        # 3 times (an AV scan race usually clears on a fresh extraction
        # into a new _MEI dir), (2) detects the bootloader's "Error"
        # dialog window specifically — the process stays ALIVE while
        # that dialog waits, so HasExited alone cannot see the failure —
        # kills it, and (3) if the update still cannot start, ROLLS
        # BACK: the previous exe is copied back over HookIP.exe and
        # started, so the user keeps a working app either way. A note
        # file tells the next launch what happened.
        q = lambda s: str(s).replace("'", "''")
        exe_q, dir_q = q(exe_path), q(exe_dir)
        old_q, restart_q = q(old_path), q(restart_path)
        ps = (
            "Wait-Process -Id %d -ErrorAction SilentlyContinue\n"
            "Start-Sleep -Milliseconds 1500\n"
            "$exe = '%s'\n"
            "$dir = '%s'\n"
            "$old = '%s'\n"
            "$restart = '%s'\n"
            "$ok = $false\n"
            "for ($i = 1; $i -le 3; $i++) {\n"
            " $p = $null\n"
            " try { $p = Start-Process -FilePath $exe "
            "-WorkingDirectory $dir -PassThru -ErrorAction Stop } "
            "catch { $p = $null }\n"
            " if ($null -eq $p) { Start-Sleep -Seconds 1; "
            "continue }\n"
            " Start-Sleep -Seconds 8\n"
            " try { $p.Refresh() } catch { }\n"
            " $alive = $false\n"
            " try { $alive = -not $p.HasExited } catch { }\n"
            " $title = ''\n"
            " try { $title = $p.MainWindowTitle } catch { }\n"
            " # Any OTHER titled window means the launch did not reach "
            "the app: "
            " 'HookIP' alone is the already-running dialog, 'Error' the "
            "bootloader crash, SmartScreen its own title. The empty-title "
            "case is the onefile parent (the real child owns the window).\n"
            " if ($alive -and $title -and "
            "($title -notlike 'HookIP v*')) {\n"
            " try { Stop-Process -Id $p.Id -Force "
            "-ErrorAction SilentlyContinue } catch { }\n"
            " continue\n"
            " }\n"
            " if ($alive) { $ok = $true; break }\n\n"
            "}\n"
            "if (-not $ok) {\n"
            " if ($old -and (Test-Path $old)) {\n"
            " $copied = $false\n"
            " try { Copy-Item $old $exe -Force; $copied = $true } "
            "catch { }\n"
            " if ($copied) {\n"
            " try { Set-Content -Path ($exe + '.rollback') -Value "
            "('update failed to start: ' + (Get-Date)) } catch { }\n"
            " }\n"
            " try { Start-Process -FilePath $exe "
            "-WorkingDirectory $dir -ErrorAction SilentlyContinue } "
            "catch { }\n"
            " } elseif ($restart -and (Test-Path $restart)) {\n"
            " try { Start-Process -FilePath $restart "
            "-WorkingDirectory (Split-Path $restart) "
            "-ErrorAction SilentlyContinue } catch { }\n"
            " }\n"
            "}\n"
            % (os.getpid(), exe_q, dir_q, old_q, restart_q))
        try:
            subprocess.Popen(
                ["powershell", "-NoProfile", "-STA", "-WindowStyle", "Hidden",
                 "-ExecutionPolicy", "Bypass", "-Command", ps],
                creationflags=0x08000000)   # CREATE_NO_WINDOW
        except OSError as exc:
            self._installing = False
            if auto:
                self.log.error(f"Could not start the update waiter: {exc}")
            else:
                messagebox.showerror(APP_NAME,
                                     f"Could not start the installer:\n{exc}")
            return
        self.log.ok(f"Installing {os.path.basename(dest)} — HookIP is closing "
                    "and your internet settings are being restored; the new "
                    "version starts automatically under the same name.")
        notify.notify("HookIP — updating",
                      "Closing and restarting with the new version "
                      "(same name, same place). Your internet settings "
                      "are restored first.", timeout_s=10, expiration_min=5)
        try:
            self.root.after(300, self.on_close)
        except (tk.TclError, RuntimeError):
            self.on_close()

    def _show_self(self):
        """Bring the window back from the tray/minimized state.

        The tray is Win32-native already (Shell_NotifyIconW + a native
        popup menu); Tk only receives the resulting events. Restoring used
        to deiconify/lift without a repaint, so a window hidden during a
        resize or a Settings rebuild could come back with stale canvas
        geometry (the "whole app looks broken after tray restore" class).
        Schedule the same coalesced present pass a Map event uses.
        """
        try:
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            self.root.deiconify()
            self.root.attributes("-alpha", 1.0)   # a fade killed by hide
            self._lock_window_style()   # re-assert: no maximize/fullscreen
            self.root.lift()
            self.root.focus_force()
            # present AFTER the window manager settles; _present_now is
            # idempotent and coalesces any Map/Visibility event that also
            # arrives for this restore.
            try:
                self.root.after(40, self._present_now)
            except (tk.TclError, RuntimeError):
                self._present_now()
        except (tk.TclError, RuntimeError):
            pass

    def _center_on_pointer_monitor(self):
        """Re-centre the window on the monitor the pointer is on.

        A Tk root gets its HWND late and its FIRST placement is often
        managed by Windows instead of honoured, and the process-level DPI
        context lays the window out in the PRIMARY monitor's pixel space:
        measured, a launch with the pointer on the left monitor still
        opened on the primary, ~6 px past its centre. Once the HWND
        exists we can ask Windows for the monitor under the pointer,
        convert the centre pin into that monitor's physical pixels
        (per-monitor DPI awareness), and re-apply it once. It never runs
        again, so it cannot fight the user dragging the window."""
        if getattr(self, "_centered_once", False):
            return
        self._centered_once = True
        plan = getattr(self, "_display", None) or {}
        cx, cy = plan.get("pos", (None, None))
        if cx is None or cy is None:
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32
            try:
                ctx = user32.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
            except (AttributeError, OSError):
                ctx = None
            try:
                # PIXELS PER LOGICAL PIXEL at the window: the factor the
                # window manager used for this HWND (never a Tk point size)
                dpi = int(user32.GetDpiForWindow(self.root.winfo_id()))
                if dpi <= 0:
                    return
                factor = dpi / 96.0
                self.root.geometry(
                    f"+{int(round(cx * factor))}+{int(round(cy * factor))}")
                self.log.debug(
                    f"Launch position: window top-left {cx:+d}{cy:+d} "
                    f"(Tk px) -> {int(round(cx * factor)):+d}"
                    f"{int(round(cy * factor)):+d} physical at "
                    f"{factor * 100:.0f}% DPI.")
            finally:
                if ctx:
                    try:
                        user32.SetThreadDpiAwarenessContext(ctx)
                    except (AttributeError, OSError):
                        pass
        except Exception:      # noqa: BLE001 - placement is cosmetic
            pass

    def _reflow_header_when_mapped(self):
        """Fit the header once the window is really mapped.

        <Configure> on the header frame fires at the FIRST layout, which
        can be a placeholder width before the window has its geometry, so
        the measured fit could keep the full label and the port badge on a
        window that cannot hold them. Retry until the root reports a real
        width, then run the measured fit once more."""
        for _attempt in range(40):
            try:
                self.root.update_idletasks()
                if self.root.winfo_width() > 120:
                    break
            except (tk.TclError, RuntimeError):
                return
            try:
                self.root.tk.call("update", "idletasks")
            except tk.TclError:
                return
            time.sleep(0.02)
        self._reflow_header()

    def _fullscreen_allowed(self):
        """The ONE answer to "may this window go fullscreen/maximized?".

        Default OFF (the shipping behavior: fakes a fixed-size, dashboard-
        like window). Settings -> Window -> "Allow fullscreen / maximize"
        turns it on for the users who asked for it. A locked build
        (HOOKIP_LOCK_FULLSCREEN=0/1) overrides the setting for testing.
        """
        env = str(os.environ.get("HOOKIP_LOCK_FULLSCREEN", "")).strip().lower()
        if env in ("0", "off", "false", "no"):
            return False
        if env in ("1", "on", "true", "yes"):
            return True
        try:
            return bool(self.cfg.fullscreen_allowed)
        except (AttributeError, TypeError, tk.TclError):
            return False

    def _is_maximized(self):
        """True when the real frame carries WS_MAXIMIZE."""
        if os.name != "nt":
            return False
        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd = user32.GetParent(self.root.winfo_id())
            if not hwnd:
                return False
            return bool(user32.GetWindowLongW(hwnd, -16) & 0x01000000)
        except Exception:          # noqa: BLE001 - state probe only
            return False

    def _apply_fullscreen_pref(self):
        """Reopen the window MAXIMIZED when that is what was remembered.

        Only when fullscreen is allowed: with the default (locked) policy a
        huge maximized size in settings must not turn into a giant window.
        """
        try:
            saved = str(self.cfg.win_geometry or "").strip().lower()
        except (AttributeError, TypeError, tk.TclError):
            return
        if saved != MAXED_GEOMETRY or not self._fullscreen_allowed():
            return
        try:
            self.root.state("zoomed")
        except tk.TclError:
            pass

    def _lock_window_style(self):
        """Apply the fullscreen policy to the real HWND.

        Locked (default): strip WS_MAXIMIZEBOX, which removes the maximize
        button and blocks Win+Up / title double-click / Aero-snap
        maximizing. It has to be re-applied rather than set once: Windows
        restores a saved style, the Tk theme edits the frame while
        styling, and - the bug users hit - the window is mapped BEFORE
        this runs, so a frame that came up maximized keeps WS_MAXIMIZE.
        The window still resizes by dragging its edges.

        Unlocked: the style bits are restored and a maximized window is
        left alone, so the restored geometry wins instead of being reset
        on every tray restore.
        """
        try:
            import ctypes
            user32 = ctypes.windll.user32
            GWL_STYLE = -16
            WS_MAXIMIZEBOX = 0x00010000
            WS_MAXIMIZE = 0x01000000
            WS_THICKFRAME = 0x00040000
            hwnd = user32.GetParent(self.root.winfo_id())
            if not hwnd:
                return
            style = user32.GetWindowLongW(hwnd, GWL_STYLE)
            if not self._fullscreen_allowed():
                want = style & ~WS_MAXIMIZEBOX
            else:
                want = style | WS_MAXIMIZEBOX
            if want != style:
                user32.SetWindowLongW(hwnd, GWL_STYLE, want)
            if not self._fullscreen_allowed() and style & WS_MAXIMIZE:
                # a window that came up MAXIMIZED keeps the style bit: the
                # restore must put it back at the clamped saved size
                try:
                    user32.ShowWindow(hwnd, 9)   # SW_RESTORE
                except Exception:      # noqa: BLE001
                    pass
                try:
                    self.root.geometry(self._restore_geometry())
                except (tk.TclError, AttributeError):
                    pass
            SWP_NOSIZE, SWP_NOMOVE = 0x0001, 0x0002
            SWP_NOZORDER, SWP_NOACTIVATE = 0x0004, 0x0010
            SWP_FRAMECHANGED = 0x0020
            user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0,
                                SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER
                                | SWP_NOACTIVATE | SWP_FRAMECHANGED)
        except Exception:          # noqa: BLE001 - cosmetic, never fatal
            pass

    def _apply_native_icon(self):
        """Set the WINDOW/taskbar HICON from the bundled .ico itself.
    
        The taskbar button does not always follow Tk's iconbitmap (and
        a path-based icon cache can keep showing the interpreter's
        python icon after a self-update replaces the exe). Loading the
        same asset LoadImageW and pushing it as WM_SETICON ICON_BIG/
        SMALL makes the running window show OUR icon immediately, even
        before Windows refreshes the exe icon cache."""
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            path = resource_path(_icon_asset())
            if not os.path.isfile(path):
                return
            IMAGE_ICON, LR_LOADFROMFILE, LR_DEFAULTSIZE = 1, 0x10, 0x40
            WM_SETICON, ICON_SMALL, ICON_BIG = 0x0080, 0, 1
            user32.LoadImageW.restype = wintypes.HANDLE
            big = user32.LoadImageW(None, path, IMAGE_ICON, 0, 0,
                                      LR_LOADFROMFILE | LR_DEFAULTSIZE)
            small = user32.LoadImageW(None, path, IMAGE_ICON, 16, 16,
                                        LR_LOADFROMFILE)
            hwnd = user32.GetParent(self.root.winfo_id())
            if not hwnd:
                return
            if big:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, big)
            if small:
                user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, small)
            self._app_hicons = (big, small)  # keep the HICONs alive
        except Exception: # noqa: BLE001 — cosmetic only
            pass
    
    
    def _restore_geometry(self):
        """Saved geometry clamped to THIS machine's work area. The
        old code only rejected a fully off-screen window; a valid
        880x780 save from a 100% desktop reopened 780 px tall on a
        150% laptop whose work area was ~680 px, pushing the bottom
        controls below the screen edge. _fit_window caps both."""
        saved = ""
        try:
            saved = str(self.cfg.win_geometry or "")
        except (AttributeError, TypeError):
            pass
        plan = getattr(self, "_display", None)
        if not plan:
            plan = _display_metrics(getattr(self, "root", None))
        return _fit_window(plan, saved)


    # arrow hit-box per bar (id() -> px), not a widget attribute
    _arrow_h_of: dict[str, int] = {}

    @staticmethod
    def _arrow_hit(sb, widget, axis, pos, arrow_h, horiz_axis, keydir=None):
        """The arrow check for a bar built by a STATIC factory.

        The bars are built by a STATIC method, so these closures have no
        `self`; this thin alias is what they call (see _arrow_scroll for
        the contract) so the helper stays reachable for a headless test
        that builds a bar without an App.
        """
        return App._arrow_scroll(sb, widget, axis, pos, arrow_h,
                                 horiz_axis, keydir)

    @staticmethod
    def _wheel_up(event):
        """Is this wheel event 'towards the top/left'?

        Tk 9 sends PIXEL deltas (a touchpad emits several small ones, and
        a notch is several events) while classic Tk sends 120 per notch -
        `delta > 0` is true for every one of them, so a slow DOWNWARD
        touchpad gesture over a bar ran the arrows the wrong way. Only
        the SIGN matters here, and it is the same for both models.
        """
        _n = getattr(event, "num", 0)
        if _n == 4:
            return True
        if _n == 5:
            return False
        try:
            return int(getattr(event, "delta", 0) or 0) > 0
        except (TypeError, ValueError):
            return True

    @staticmethod
    def _scroll_target(widget, axis="y"):
        """The thing an arrow press / wheel notch on a scrollbar scrolls.

        A Canvas and a Treeview scroll in PIXELS; a Text scrolls in LINE
        units - so a shared step must ask the widget, never assume.
        """
        return ("pixels" if widget.winfo_class() in ("Canvas", "Treeview")
                else "units")

    @staticmethod
    def _scroll_step(widget, axis="y", notches=1):
        """A wheel notch of this widget, in ITS own units.

        One line per notch over a long log is unusably slow; 3 lines /
        ~60 px is what Windows apps move and what the log pane already
        used.
        """
        if App._scroll_target(widget, axis) == "pixels":
            return int(60 * notches)
        return int(3 * notches)

    # REMOVED: _scroll_inside(). It was a SECOND copy of the scroll
    # arithmetic ("Used by both the wheel bindings and the arrow buttons")
    # that nothing called: the wheel path and the arrow buttons both go
    # through _scroll_step/_scroll_step_axis, which honour the target's own
    # unit (3 lines vs 60 px). A dead copy with a confident docstring is
    # how a fix gets applied to the wrong one of two identical helpers.
        return "break"

    # ---- ONE GESTURE, BOTH AXES (long pages are usable) ---------------
    # A long page only scrolls DOWN with the wheel; reading a wide log
    # line or a JSON blob needed a drag on a 4 px thumb. Every pane now
    # answers the wheel for BOTH axes:
    #   * plain wheel           -> up/down  (or left/right over a bar)
    #   * Shift  + wheel        -> sideways
    #   * Ctrl / Ctrl+Shift     -> fast (3x, toward the gesture sign)
    #   * Alt    + wheel        -> the OTHER axis (a trackpad with no
    #                              Shift chord still gets horizontal)
    #   * click on the pane + mouse wheel moves it (Windows convention),
    #     so a laptop wheel with the pointer over a long page just works
    # These follow the window's FOCUSED pane: after a click inside any
    # long page the wheel drives THAT page, wherever the pointer happens
    # to be (see _bind_auto_scroll).
    SCROLL_FAST = 3          # Ctrl/Ctrl+Shift multiplier
    SCROLL_FLIP = 0          # 1 borrows the wheel: plain = sideways
                             # (Shift/Alt then give the vertical page)
    SCROLL_FAST_STEP = 3     # notches per fast gesture
    # What the Text class answered with the mouse wheel BEFORE HookIP
    # took it over (Tk 9: 3 lines per notch; older Tk: a page with Shift).
    # Kept as a reference so the regression tests can prove the takeover
    # happened on a real interpreter (SCROLL_CLASS_BINDINGS).
    SCROLL_PAGE_CLASS = ("Text", "TextShift")
    SCROLL_CLASS_BINDINGS: dict = {}

    @staticmethod
    def _scroll_step_axis(widget, axis="y", notches=1):
        """One notch on `axis`, in the widget's own units, fast or not.

        A Canvas/Treeview moves in pixels (60 per notch), a Text in LINE
        units (3 per notch) - asking the widget is what keeps a pane from
        jumping a whole page.
        """
        n = max(1, int(notches))
        if App._scroll_target(widget, axis) == "pixels":
            return int(60 * n)
        return int(3 * n)

    @staticmethod
    def _scroll_gesture(event, flip=False):
        """(axis, direction, fast) for a wheel event. Pure: testable.

        direction is +1 toward the END of the axis (down/right) and -1
        toward the START (up/left); Tk's delta sign and X11's button
        numbers both map here. `state` is Tk's bitmask; a missing one
        means "no modifiers".

        THE GESTURE MAP (one rule for every pane):
          plain wheel          -> up/down
          Shift + wheel        -> sideways (Tk's own TextShift already
                                  moves a Text; ours follows it)
          Alt + wheel          -> the OTHER axis (a trackpad with no
                                  Shift chord still gets horizontal)
          Ctrl / Ctrl+Shift    -> fast (3x, saved up by the caller)
        `flip` turns the AXES around (a user preference): the plain wheel
        goes sideways and Shift/Alt bring back the vertical page. The
        modifier rule itself never changes.
        """
        up = bool(App._wheel_up(event))
        try:
            state = int(getattr(event, "state", 0) or 0)
        except (TypeError, ValueError):
            state = 0
        ctrl = bool(state & 0x4)            # Control_L
        shift = bool(state & 0x1)           # Shift_L
        alt = bool(state & 0x20000)         # Alt_L / Mod1
        # sideways when Shift/Alt is held - or when it is NOT and the user
        # flipped the axes
        sideways = (shift or alt) != bool(flip)
        axis = "x" if sideways else "y"
        direction = -1 if up else 1
        return axis, direction, ctrl

    @staticmethod
    def _bind_auto_scroll(widget, pane, fast=None):
        """Hook ONE widget: any wheel over it drives `pane` (both axes).

        `pane` is what has yview/xview (a Text, a Canvas); `widget` is
        the thing that receives the event. `fast` overrides SCROLL_FAST
        per pane (the FAQ reads like an article; the diagnostics tree is
        a form). `_bind_pane_wheel` applies it to a whole pane, its
        toolbar and the gaps around it.
        """
        fast = App.SCROLL_FAST if fast is None else fast

        def _gesture(event, _pane=pane):
            # ONE HANDLER PER GESTURE: this Tk runs BOTH the widget's
            # script and a matching class binding for one event, and a bar
            # nested in the pane answers with its own script, so the claim
            # set is what keeps it to one step.
            if not _wheel_claim(event, widget):
                return None
            # THE POINTER'S OWN WIDGET DECIDES FIRST: a scrollbar nested
            # in this pane (the exclusions box, the log, a table) answers
            # the wheel itself, and the pane handler must not add a second
            # step on top of it. Tk sends the event to the widget under
            # the pointer; the subs for its ancestors are NOOPs.
            try:
                _under = str(event.widget)
            except (tk.TclError, AttributeError):
                _under = str(widget)
            if _under != str(widget) and _under.startswith(str(widget)):
                return None
            # A CLICKED PANE KEEPS THE WHEEL: whatever the pointer is over
            # now (a toolbar, a label, the gap beside the text), the page
            # the reader clicked into is the one that moves.
            App._focus_pane = _pane
            axis, direction, ctrl = App._scroll_gesture(
                event, flip=bool(App.SCROLL_FLIP))
            _target = App._auto_scroll_target(_pane, fallback=_pane)
            _auto_scroll_trace(f"{axis} {direction:+d} fast={ctrl} "
                                f"widget={widget} pane={_target}")
            App._scroll_pane(_target, axis, direction, ctrl, fast)
            # NEVER "break": this Tk only honours it on beta widget paths,
            # and Tk's own Scrollbar binding is armed add="+" (it breaks
            # on its own); _wheel_claim is what keeps one step per notch.
            return None

        # add="+" EVERYWHERE: a bare bind would REPLACE the widget's own
        # wheel handler (one handler per widget is the rule).
        try:
            widget.bind("<MouseWheel>", _gesture, add="+")
            widget.bind("<Button-4>", _gesture, add="+")
            widget.bind("<Button-5>", _gesture, add="+")
        except (tk.TclError, AttributeError):
            return widget
        return widget

    @staticmethod
    def _bind_input_wheel(widget, pane, fast=None):
        """A wheel over an INPUT moves the PAGE, not the control.

        Tk answers the notch itself: `ttk::combobox::Scroll` steps a
        dropdown through its VALUES and the entry class moves the
        caret inside a long value. Neither is what a wheel means over a
        FORM, and both leave the page dead under three of the seven
        Settings inputs. The notch is claimed BEFORE Tk sees it, so one
        gesture is still one step - the same claim the scrollbars use.
        """
        fast = App.SCROLL_FAST if fast is None else fast

        def _gesture(event, _pane=pane):
            # no claim, no step: Tk's own binding runs after this one
            if not _wheel_claim(event, widget):
                return "break"
            App._focus_pane = _pane
            axis, direction, ctrl = App._scroll_gesture(
                event, flip=bool(App.SCROLL_FLIP))
            _target = App._auto_scroll_target(_pane, fallback=_pane)
            _auto_scroll_trace(f"{axis} {direction:+d} fast={ctrl} "
                                f"input={widget} pane={_target}")
            App._scroll_pane(_target, axis, direction, ctrl, fast)
            return "break"

        try:
            widget.bind("<MouseWheel>", _gesture, add="+")
            widget.bind("<Button-4>", _gesture, add="+")
            widget.bind("<Button-5>", _gesture, add="+")
        except (tk.TclError, AttributeError):
            return widget
        return widget

    @staticmethod
    def _scroll_pane(pane, axis, direction, fast=False, multiplier=3):
        """Scroll `pane` one step on `axis` toward `direction`. Never raises."""
        if pane is None:
            return False
        notches = multiplier if fast else 1
        step = App._scroll_step_axis(pane, axis, notches) * int(direction)
        try:
            if axis == "y":
                pane.yview_scroll(step, "units")
            else:
                pane.xview_scroll(step, "units")
        except (tk.TclError, AttributeError, TypeError):
            return False
        return True

    @staticmethod
    def _auto_scroll_target(pane, fallback=None):
        """`pane` when the KEYBOARD FOCUS is inside it, else `fallback`.

        Windows convention: a pane you CLICKED into keeps the wheel even
        after the pointer moves over a toolbar or a label - that is what
        makes a long page wheel-scrollable wherever the pointer sits.
        With nothing focused (a fresh launch) the widget under the
        pointer keeps its own pane, so the wheel never feels dead."""
        if App._focus_pane is not pane or pane is None:
            return fallback
        try:
            focus = pane.focus_get()
        except (tk.TclError, AttributeError, RuntimeError):
            return fallback
        cur = focus
        for _ in range(40):
            if cur is None:
                return fallback
            if cur is pane:
                return pane
            try:
                cur = cur.master
            except AttributeError:
                return fallback
        return fallback

    @staticmethod
    def _arrow_scroll(sb, widget, axis, pos, arrow_h, horiz_axis,
                      keydir=None):
        """An ARROW BUTTON on a scrollbar must scroll the PANE, correctly.

        THE BUG THIS EXISTS FOR: the arrow buttons are drawn INSIDE the
        bar (top/bottom, or left/right), and they used to be hit more
        often than the bar itself - but a wheel or click aimed at them
        was handled as a normal scroll. On the horizontal bar an arrow
        got a VERTICAL step, i.e. nothing at all, and on a narrow pane
        (the exclusions box is four lines tall) the arrows ate most of the
        trough: "aiming them needs inside, not the outside".

        A press within ARROW_H of either end scrolls exactly ONE step in
        the arrow's direction, whether it came from the wheel or a click.
        THE ARROW DECIDES THE DIRECTION, NOT THE WHEEL: hovering the TOP
        arrow and spinning down used to scroll UP (the wheel sign won, so
        the arrow read as broken); now the arrow under the pointer is
        followed and only the part of the bar between the arrows uses
        `keydir` (wheel direction). Returns "break" when handled, None
        otherwise.
        """
        if widget is None or pos is None:
            return None
        try:
            span = int(sb.winfo_height() if axis == "y"
                       else sb.winfo_width())
        except (tk.TclError, AttributeError):
            return None
        try:
            p = int(pos)
        except (TypeError, ValueError):
            return None
        if span <= 3 * arrow_h:
            # A BAR ONLY A LITTLE TALLER THAN ITS ARROWS has no trough to
            # aim at (the exclusions box is four lines high): every press
            # is an arrow press, or the bar cannot be used at all.
            return App._arrow_step(widget, axis, horiz_axis,
                                   -1 if p < span / 2 else 1)
        if p < arrow_h:
            sign = -1
        elif p > span - arrow_h:
            # A BOTTOM/RIGHT ARROW ONLY EVER MEANS "FORWARD". Keeping the
            # wheel's sign here made an upward notch over the bottom arrow
            # scroll BACK while the arrow itself points down.
            sign = 1
        elif keydir is not None:
            sign = -1 if keydir else 1      # trough/wheel: the wheel decides
        else:
            return None
        return App._arrow_step(widget, axis, horiz_axis, sign)

    @staticmethod
    def _arrow_step(widget, axis, horiz_axis, sign):
        """One step of a scrollbar arrow, in the widget's own units."""
        try:
            if axis == "y":
                widget.yview_scroll(sign * App._scroll_step(widget, "y"),
                                    "units")
            elif horiz_axis is not None:
                # the horizontal path always carries the method name
                getattr(widget, horiz_axis)(
                    sign * App._scroll_step(widget, "x"), "units")
        except (tk.TclError, AttributeError, TypeError, ValueError):
            pass
        return "break"

    @staticmethod
    def _vscrollbar(parent, widget, tip=None, arrow_h=15):
        """Fast standard ttk UP/DOWN scrollbar wired to `widget`; the
        caller places it (pack it BEFORE the widget it scrolls).

        Every scrollbar carries a tooltip: they are interactive controls
        (click the arrows, drag the thumb) and were the one class of
        control with no explanation at all.

        THE ARROWS ARE PART OF THE BAR: an arrow is ~15 px of the bar and
        the bar is often only a little taller than that. Aiming at the
        "inside" (the arrow) must scroll the pane, and a wheel notched
        over ANY part of the bar must scroll it too - a ttk scrollbar has
        no wheel binding of its own, which read as a dead control.
        `arrow_h=0` marks a bar whose arrows must behave like the trough
        (the dashboard's whole-page bar, driven by its own handlers).
        THE WHEEL IS THE GESTURE (see _bind_shift_x): plain = up/down
        under the arrows, Shift = sideways, Ctrl = 3x. A HORIZONTAL bar
        scrolls SIDEWAYS on a plain notch instead of being swallowed by
        an up/down handler that could move nothing (the "the horizontal
        bar is dead" bug).
        """
        sb = ttk.Scrollbar(parent, command=widget.yview, name="hookip_sb_y")
        widget.configure(yscrollcommand=sb.set)
        try:
            Tooltip(sb, tip or "Scroll this pane up and down (the mouse "
                     "wheel works anywhere over it).")
        except Exception:      # noqa: BLE001 - a tip must never break a pane
            pass

        def _wheel(event, _sb=sb, _w=widget, _owner=App._arrow_hit):
            # SHIFT (or Alt) ON A BAR IS THE SIDEWAYS GESTURE (see
            # _bind_shift_x): answering BOTH axes from one plain-wheel
            # handler meant the v bar swallowed the notch that
            # neutralised Shift first, so a sideways swipe over the
            # vertical bar did nothing at all.
            if App._scroll_gesture(event)[0] != "y":
                return None
            if not _wheel_claim(event, _sb):
                return None
            up = App._wheel_up(event)
            try:
                _y = event.y_root - _sb.winfo_rooty()
            except (tk.TclError, AttributeError):
                _y = None
            # the ARROW UNDER THE POINTER wins OVER THE WHEEL DIRECTION
            # (spinning DOWN over the TOP arrow scrolls UP - the arrow's
            # own contract, see _arrow_scroll). The GESTURE is untouched:
            # this handler only answers the vertical axis, so Shift over
            # an arrow is still answered by the sideways handler.
            if _owner(_sb, _w, "y", _y, arrow_h, None,
                                 keydir=up) is not None:
                return None
            try:
                _ctrl = App._scroll_gesture(event)[2]
                _w.yview_scroll(
                    (-1 if up else 1) * App._scroll_step(
                        _w, "y", App.SCROLL_FAST_STEP if _ctrl else 1),
                    "units")
            except (tk.TclError, AttributeError, TypeError):
                pass
            return None

        def _press(event, _sb=sb, _w=widget, _owner=App._arrow_hit):
            try:
                _y = event.y_root - _sb.winfo_rooty()
            except (tk.TclError, AttributeError):
                return None
            # a CLICK on an end arrow: one step, the arrow's direction;
            # a click anywhere else returns None so the classic binding
            # (page forward/back, thumb drag) still runs
            try:
                _rel = int(getattr(event, "y", 0))
            except (TypeError, ValueError):
                _rel = None
            return _owner(_sb, _w, "y", _rel, arrow_h, None)

        if arrow_h:
            try:
                sb.bind("<MouseWheel>", _wheel, add="+")
                sb.bind("<Button-4>", _wheel, add="+")
                sb.bind("<Button-5>", _wheel, add="+")
                # fires BEFORE the classic scrollbar binding, which stays
                # on for the trough/thumb (returning None lets it run)
                # NO add="+": the classic Tt scrollbar binding is bound
                # through the CLASS, so a widget binding that returns
                # "break" suppresses it by itself - with add="+" Tk runs
                # the two as one script and even an early "break"
                # continues into the arrow's own page-scroll (measured: a
                # click on the arrow moved a whole page).
                sb.bind("<ButtonPress-1>", _press)
            except (tk.TclError, AttributeError):
                pass
            App._arrow_h_of[str(sb)] = int(arrow_h)
            # SHIFT+WHEEL IS THE SIDEWAYS GESTURE, and this bar sits ON
            # TOP of the pane: without a binding here the notch that the
            # user aimed at the bar never reached the pane's horizontal
            # handler at all (Windows users and trackpads both emit it).
            App._bind_shift_x(sb, widget, "y")
        return sb

    @staticmethod
    def _bind_shift_x(sb, widget, axis="y"):
        """The ONE extra wheel rule on a scrollbar (Ctrl is handled by the
        per-bar handler itself, its step is multiplied there).

        A bar sits ON TOP of its pane and swallows every notch aimed at
        it, so the sideways gesture has to be answered HERE: Shift+wheel
        (Windows users and trackpads both emit it) moves the pane's
        horizontal view. On a HORIZONTAL bar (`axis="x"`) a PLAIN notch
        does the same - that bar has nothing else to do with a wheel, and
        an up/down handler over it used to move nothing while still
        accepting the event (the "the horizontal bar is dead" bug)."""
        def _wheel_x(event, _w=widget, _sb=sb, _plain=False):
            if not _plain and App._scroll_gesture(event)[0] != "x":
                # a plain notch over a VERTICAL bar is the up/down
                # gesture, which its own handler answers
                return None
            # ONE ANSWER PER NOTCH (against its own plain handler, which
            # also runs on Shift in this Tk): Tk's own TextShift step
            # stays, ours is the one that is shared out.
            if not _wheel_claim(event, _sb):
                return None
            up = App._wheel_up(event)
            pixels = App._scroll_target(_w, "x") == "pixels"
            step = (60 if pixels else 3)
            _w.xview_scroll(-step if up else step, "units")
            return None
        try:
            sb.bind("<Shift-MouseWheel>", _wheel_x, add="+")
            sb.bind("<Shift-Button-4>", _wheel_x, add="+")
            sb.bind("<Shift-Button-5>", _wheel_x, add="+")
            if axis == "x":
                sb.bind("<MouseWheel>",
                        lambda e, _f=_wheel_x: _f(e, _plain=True), add="+")
        except (tk.TclError, AttributeError):
            pass

    @staticmethod
    def _hscrollbar(parent, widget, tip=None, arrow_h=15):
        """Fast standard ttk LEFT/RIGHT scrollbar wired to `widget`.

        Same arrow contract as the vertical bar: a wheel or click on an
        END ARROW scrolls one step SIDEWAYS (the wheel code used to apply
        a vertical step to the horizontal bar, i.e. nothing at all).
        """
        sb = ttk.Scrollbar(parent, orient="horizontal", command=widget.xview,
                           name="hookip_sb_x")
        widget.configure(xscrollcommand=sb.set)
        try:
            Tooltip(sb, tip or "Scroll this pane left and right — long "
                     "lines and wide rows are clipped without it.")
        except Exception:      # noqa: BLE001
            pass

        def _wheel(event, _sb=sb, _w=widget, _owner=App._arrow_hit):
            # this bar ONLY has a horizontal view: every notch (plain,
            # Shift or Alt) is the sideways gesture
            if not _wheel_claim(event, _sb):
                return None
            left = App._wheel_up(event)
            try:
                _x = event.x_root - _sb.winfo_rootx()
            except (tk.TclError, AttributeError):
                _x = None
            if _owner(_sb, _w, "x", _x, arrow_h,
                                 "xview_scroll", keydir=left) is not None:
                return None
            try:
                _ctrl = App._scroll_gesture(event)[2]
                _w.xview_scroll(
                    (-1 if left else 1) * App._scroll_step(
                        _w, "x", App.SCROLL_FAST_STEP if _ctrl else 1),
                    "units")
            except (tk.TclError, AttributeError, TypeError):
                pass
            return None

        def _press(event, _sb=sb, _w=widget, _owner=App._arrow_hit):
            try:
                _x = event.x_root - _sb.winfo_rootx()
            except (tk.TclError, AttributeError):
                return None
            try:
                _rel = int(getattr(event, "x", 0))
            except (TypeError, ValueError):
                _rel = None
            return _owner(_sb, _w, "x", _rel, arrow_h,
                                     "xview_scroll")

        if arrow_h:
            try:
                sb.bind("<MouseWheel>", _wheel, add="+")
                sb.bind("<Button-4>", _wheel, add="+")
                sb.bind("<Button-5>", _wheel, add="+")
                sb.bind("<ButtonPress-1>", _press)
            except (tk.TclError, AttributeError):
                pass
            App._arrow_h_of[str(sb)] = int(arrow_h)
            App._bind_shift_x(sb, widget, "x")
        return sb

    # ------------------------------------------------------------------
    # Widget classes that scroll THEMSELVES (a wheel over one must never
    # also move the page behind it).
    SCROLLABLE_CLASSES = ("Text", "Canvas", "Treeview", "Listbox",
                          "Scrollbar", "TScrollbar", "TkScrollbar")
    # ...and what a PAGE WALK skips. Same list minus Canvas: a canvas is
    # the page container itself on every scrolling pane (Settings,
    # Dashboard, the tab bodies), so skipping it would skip its subtree.
    SCROLLS_ITSELF = ("Text", "Treeview", "Listbox", "Scrollbar",
                       "TScrollbar", "TkScrollbar")
    # An input never scrolls a page: Tk turns a notch over one through
    # its own values/text, so a page that leaves it unbound ignores the
    # wheel exactly there (the reported "the Settings page does not
    # scroll over the inputs").
    INPUT_CLASSES = ("TEntry", "TCombobox", "TKEntry", "Entry",
                     "TSpinbox", "Spinbox")

    SB_W = 13        # a clam scrollbar's width/height in px

    # Settings' Error-reports status text. It is a whole sentence of plain
    # English (cause + "nothing is lost"), so it MUST wrap: a one-line
    # Label asked for 956 px inside the 820 px default window and painted
    # outside it. This is the width it wraps at until the form re-measures;
    # _diag_status_fit() replaces it with the real row width afterwards.
    _DIAG_WRAPLENGTH = 520

    @staticmethod
    def _scrollbar_rect(width, height, bw, bh):
        """Where (x, y, w, h) each bar goes around a text box. Pure.

        The vertical bar hugs the RIGHT edge of the text box and the
        horizontal bar the BOTTOM edge; the two meet in the corner square
        without overlapping (the vertical one stops one SB_W above the
        bottom). Returns ((x, y, w, h) for the vertical, ... horizontal).
        """
        bw = max(1, int(bw))
        bh = max(1, int(bh))
        bar = App.SB_W
        vert = (max(0, bw - bar), 0, bar, max(1, bh - bar))
        horiz = (0, max(0, bh - bar), max(1, bw - bar), bar)
        return vert, horiz

    @staticmethod
    def _place_scrollbars(holder, text, bars):
        """`place` the bars exactly around `text` and keep them there.

        Re-runs on the holder's <Configure> (a resize) and on the text's
        <Configure> (a re-layout), and never touches the pointer or the
        view: geometry only.
        """
        try:
            sb_y, sb_x = bars
        except (TypeError, ValueError):
            return
        # a Text that must stay clear of the bars lives in a holder placed
        # at exactly the text box minus the gutter (_build_log_tab)
        clip = text.master if str(text.master) != str(holder) else None
        state = {"after": None}

        def _apply(_e=None):
            try:
                hw = max(holder.winfo_width(), 1)
                hh = max(holder.winfo_height(), 1)
            except (tk.TclError, AttributeError):
                return
            if hw <= 1 or hh <= 1:
                return          # not laid out yet: the next Configure calls us
            (vx, vy, vw, vh), (hx_, hy, hw_, hh_) = App._scrollbar_rect(
                hw, hh, hw, hh)
            try:
                if clip is not None:
                    # the gutter (13 px right, 13 px bottom) belongs to the
                    # bars; the text-only holder takes the rest
                    clip.place(x=0, y=0, width=vx, height=hy)
                sb_y.place(x=vx, y=vy, width=vw, height=vh)
                sb_x.place(x=hx_, y=hy, width=hw_, height=hh_)
            except (tk.TclError, AttributeError):
                return

        def _deferred(_e=None):
            """Coalesce bursts of <Configure> into one placement."""
            prev = state.get("after")
            if prev is not None:
                try:
                    holder.after_cancel(prev)
                except (tk.TclError, ValueError, AttributeError):
                    pass

            def _run():
                state["after"] = None
                _apply()
            try:
                state["after"] = holder.after_idle(_run)
            except (tk.TclError, RuntimeError):
                _apply()

        for _w in (holder, text):
            try:
                _w.bind("<Configure>", _deferred, add="+")
            except (tk.TclError, AttributeError):
                pass
        _apply()

    def _bind_pane_wheel(self, root_widget, pane, shift_x=True, fast=None):
        """BOTH axes over a WHOLE pane: down the tree, exactly one script.

        Every widget under `root_widget` (the toolbar above the text, the
        labels, the blank gaps) drives `pane`, so a LONG page scrolls
        wherever the wheel happens to be - Tk delivers the wheel to the
        widget under the pointer and it never bubbles, which is why a
        notch over a label used to do NOTHING.

        A SCROLLABLE PANE OWNS ITS WHEEL: a Text/Listbox/Canvas/Treeview
        that scrolls itself (the exclusions box, the compact dashboard)
        is skipped together with its whole subtree, and a SCROLLBAR is
        never given the page handler at all - it carries its own wheel
        rule (arrows first, then one step), so the walk must not add a
        second step on top of it. THE TEST IS THE WIDGET CLASS, never a
        path string: a path can be accidentally renamed and the check
        then silently stops matching.

        No Shift handler is added per widget: Tk's own class binding
        already answers Shift+wheel (TextShift) and our single gesture
        handler is the one that follows it, so a widget keeps one script.

        AN INPUT IS NOT A SCROLLER. Tk's class bindings turn a wheel over
        a combobox through its values (`ttk::combobox::Scroll`) and a
        wheel over an entry through its text; neither moves a page, so
        without our own handler those controls are holes in the page -
        the Settings form ignored the wheel over its dropdowns and its
        entries while every label around them scrolled. The two rules
        are not interchangeable: _bind_auto_scroll NEXT TO the input
        (it keeps an inner widget's notches, by design) and
        _bind_input_wheel ON it, which claims the notch first.
        """
        if pane is None:
            return None
        base = str(pane)
        seen = set()
        todo = [root_widget]
        while todo:
            w = todo.pop()
            if w is None or str(w) in seen:
                continue
            seen.add(str(w))
            try:
                _cls = str(w.winfo_class())
            except (tk.TclError, AttributeError):
                _cls = ""
            _is_pane = str(w) == base
            # THE TEST IS THE WIDGET CLASS, never a path string: a path
            # can be renamed and the check then stops matching silently.
            if not _is_pane and _cls in App.SCROLLS_ITSELF:
                continue                     # its own wheel, its own page
            try:
                App._bind_auto_scroll(w, pane, fast)
            except Exception:      # noqa: BLE001 - a tip never breaks a pane
                pass
            if not _is_pane and _cls in App.INPUT_CLASSES:
                App._bind_input_wheel(w, pane)
            try:
                todo.extend(w.winfo_children())
            except (tk.TclError, AttributeError):
                pass
        # THE IMPLICIT MIDDLE-DRAG: Tk 9 selects text with a wheel drag on
        # Windows and, worse, an IMPLICIT grab was what let a notch over
        # the Text answer our binding at all in a test harness. One
        # gesture handler means no drag-grab is wanted.
        try:
            pane.bind("<ButtonPress-2>", lambda _e: None)
            pane.bind("<ButtonRelease-2>", lambda _e: None)
        except (tk.TclError, AttributeError):
            pass
        return pane


    def _bind_dash_page(self, dcanvas, dash_body):
        """The compact dashboard answers the wheel on BOTH axes.

        A wheel over a card, a label or the blank gap used to do NOTHING
        (Tk delivers the event to the widget under the pointer and it
        never bubbles), and a long page only moved DOWN. Every widget of
        the page now drives the canvas - Shift/Alt go sideways when a
        wide table made the page scrollable, Ctrl is 3x - and a nested
        table keeps its own wheel.

        ARMED AFTER LAYOUT, NOT DURING THE BUILD: every card, sparkline
        label and table row is created a few ms after the first paint
        (the status tick re-creates the row widgets), so a walk taken
        mid-build left the cells that appear later deaf to the wheel.
        """
        try:
            dcanvas.bind("<Map>",
                         lambda _e: self._arm_dash_page(dcanvas, dash_body),
                         add="+")
        except (tk.TclError, AttributeError):
            pass
        try:
            self.root.after_idle(
                lambda: self._arm_dash_page(dcanvas, dash_body))
        except (tk.TclError, RuntimeError):
            self._arm_dash_page(dcanvas, dash_body)

    def _arm_dash_page(self, dcanvas, dash_body):
        """Bind the wheel over the whole built dashboard page (once)."""
        def _walk(w):
            try:
                if str(w.winfo_class()) in App.SCROLLABLE_CLASSES:
                    return
            except (tk.TclError, AttributeError):
                return
            App._bind_auto_scroll(w, dcanvas)
            for _child in w.winfo_children():
                _walk(_child)
        try:
            _walk(dash_body)
            App._bind_auto_scroll(dcanvas, dcanvas)
            dcanvas.configure(scrollregion=dcanvas.bbox("all"))
        except (tk.TclError, RuntimeError, AttributeError):
            return
        self._dash_page = dash_body

    def _own_class_wheel(self):
        """Take the mouse wheel over from Tk's Text CLASS binding (once).

        A widget-level binding cannot stop a CLASS binding: with Tk's own
        `<Text> <MouseWheel>` still armed a notch moved THREE LINES from
        the class AND our step from the widget binding (measured ~6 px,
        "half a notch"), and Shift+<MouseWheel> paged the pane first. The
        reference copies are kept in SCROLL_CLASS_BINDINGS for the
        regression tests (the historic "no page without Shift" rule); one
        handler then owns both axes on every pane.
        """
        if getattr(App, "_class_wheel_cleared", False):
            return
        App._class_wheel_cleared = True
        try:
            for _cls in App.SCROLL_PAGE_CLASS:
                _bound = str(self.root.tk.call("bind", _cls,
                                               "<MouseWheel>") or "")
                App.SCROLL_CLASS_BINDINGS[_cls] = _bound
                if _bound:
                    self.root.tk.call("bind", _cls, "<MouseWheel>", "")
        except (tk.TclError, AttributeError, RuntimeError):
            pass

    def _style(self):
        self._own_class_wheel()
        s = ttk.Style(self.root)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL,
                    bordercolor="#2a3040", lightcolor=PANEL, darkcolor=PANEL)
        s.configure("TNotebook", background=BG, borderwidth=0)
        # TAB WIDTH: clam's tab padding default is 8 px and the focus ring
        # is drawn INSIDE the label, taking a few px off each side of the
        # text. With the old size the longest labels ("Diagnostics",
        # "Activity log") no longer fitted at that point and Tk pushed the
        # end onto a SECOND line - focusing a tab stretched the strip and
        # jogged every tab to its right. 16 px leaves room for the ring.
        #
        # NO FOCUS RING ON TABS, IN ANY COLOUR. Tk's clam theme paints the
        # keyboard-focus indicator INSIDE the tab label, around the text.
        # That rectangle was reported three times in a row: black (Tk's
        # default dotted look), then ACCENT blue, then grey - every colour
        # still drew a box around the selected tab's label, so the outline
        # itself was the bug, not its hue.
        #
        # MEASURED ON TK 9.0.4: s.layout("Notebook.Tab", ...) does NOT take
        # effect on the clam base element (it still reports Notebook.focus
        # afterwards). A DERIVED style does - the same layout registered as
        # "NoFocus.TNotebook.Tab" really renders without the focus element
        # (130 ring pixels before, 0 after, on a focused notebook). The
        # notebook therefore uses "NoFocus.TNotebook"; every other tab
        # setting below is mirrored onto that derived name.
        s.layout("NoFocus.TNotebook.Tab", [
            ("Notebook.tab", {"sticky": "nswe", "children": [
                ("Notebook.padding", {"sticky": "nswe", "children": [
                    ("Notebook.label", {"sticky": "nswe"})]})]})])
        s.configure("NoFocus.TNotebook.Tab", background=PANEL,
                    foreground=MUTED, padding=(16, 7),
                    font=("Segoe UI", 10))
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                    padding=(16, 7), font=("Segoe UI", 10))
        # THE BLUE OUTLINE (selected tab): clam draws the tab as a BOX made
        # of bordercolor + lightcolor + darkcolor, and its defaults paint a
        # light bevel on the top/left edge - around the selected tab that
        # read as a glowing 2 px outline against the dark strip (the
        # selected label sat inside a halo, not in its tab). The bevel is
        # derived from the LIGHT/DARK colours the app never overrode, so
        # `bordercolor` alone could not remove it. Both are mapped to the
        # tab's own background now: no halo around the selected label.
        s.map("TNotebook.Tab", background=[("selected", "#202634")],
              foreground=[("selected", ACCENT)],
              lightcolor=[("selected", "#202634"), ("!selected", "#202634")],
              darkcolor=[("selected", "#202634"), ("!selected", "#202634")])
        # the SAME map on the derived tab style the notebook actually uses
        s.map("NoFocus.TNotebook.Tab", background=[("selected", "#202634")],
              foreground=[("selected", ACCENT)],
              lightcolor=[("selected", "#202634"), ("!selected", "#202634")],
              darkcolor=[("selected", "#202634"), ("!selected", "#202634")])
        s.map("NoFocus.TNotebook", lightcolor=[("selected", "#202634")],
              darkcolor=[("selected", "#202634")])
        s.configure("NoFocus.TNotebook", lightcolor="#202634",
                    darkcolor="#202634")
        s.configure("TNotebook", lightcolor="#202634", darkcolor="#202634")
        # NOT COLOUR ALONE: once the bevel was gone the selected tab was
        # told apart only by the blue label, which a colour-blind reader
        # cannot see. The selected tab now sits RAISED out of the strip,
        # so the active page reads by shape.
        s.map("Notebook.padding", relief=[("selected", "raised"),
                                          ("!selected", "flat")])
        s.configure("Card.TFrame", background=PANEL)
        s.configure("TLabel", background=PANEL, foreground=FG)
        s.configure("Muted.TLabel", foreground=MUTED)
        s.configure("TButton", background="#202634", foreground=FG, padding=(12, 6))
        s.map("TButton", background=[("active", "#2a3244")])
        s.configure("TCheckbutton", background=PANEL, foreground=FG)
        s.map("TCheckbutton", background=[("active", PANEL)])
        s.configure("TEntry", fieldbackground="#0d1017", foreground=FG, insertcolor=FG,
                    selectbackground="#2d3b5c", selectforeground=FG)
        s.configure("TCombobox", fieldbackground="#0d1017", foreground=FG,
                    background="#202634", arrowcolor=FG, bordercolor="#2a3040",
                    lightcolor="#0d1017", darkcolor="#0d1017",
                    selectbackground="#0d1017", selectforeground=FG)
        s.map("TCombobox", fieldbackground=[("readonly", "#0d1017"), ("active", "#0d1017")],
              foreground=[("readonly", FG), ("active", FG)],
              selectbackground=[("readonly", "#0d1017")],
              selectforeground=[("readonly", FG)])

        # Treeview (tables) — clam's default is white-on-white otherwise
        # selected cells/rows use the SAME soft teal as a text selection:
        # one highlight colour for the whole app, not four different blues
        s.configure("Treeview", background="#0d1017", foreground=FG,
                    fieldbackground="#0d1017", rowheight=24, bordercolor="#2a3040",
                    lightcolor="#0d1017", darkcolor="#0d1017")
        s.map("Treeview", background=[("selected", faq.SEL_BG)],
              foreground=[("selected", faq.SEL_FG)])
        s.configure("Treeview.Heading", background="#202634", foreground=FG,
                    relief="flat", padding=(6, 5), font=("Segoe UI Semibold", 9))
        s.map("Treeview.Heading", background=[("active", "#2a3244")])

        # combobox dropdown list. The popdown is a CLASSIC tk.Listbox whose
        # class is Listbox, so a `*Listbox.` pattern is the one that reaches
        # it (the old `*TCombobox*Listbox.` rules matched nothing and the
        # drop-down stayed Tk's default). The option NAMES are the legacy
        # spellings Tk 9's option database still maps for Listbox -
        # `selectbackground` (lowercase) is silently ignored there.
        self.root.option_add("*Listbox.background", "#0d1017")
        self.root.option_add("*Listbox.foreground", FG)
        self.root.option_add("*Listbox.selectBackground", faq.SEL_BG)
        self.root.option_add("*Listbox.selectForeground", faq.SEL_FG)

        # FAST STANDARD SCROLLBARS: the old Win7 image-element scrollbars
        # looked nice but made the whole window drag: every resize redrew
        # 4 PhotoImage element sets through Tk's image pipeline (measured
        # ~420 ms per resize; the same code with plain ttk scrollbars is
        # ~40 ms). Style the native clam scrollbar in the same blue family
        # — no images, no per-resize image work.
        s.configure("TScrollbar", background="#202634",
                    troughcolor="#0d1017", bordercolor="#2a3040",
                    arrowcolor="#c9d6f0", relief="flat")
        s.map("TScrollbar", background=[("active", "#2a3244")])

    def _build(self):
        # header ----------------------------------------------------------
        head = tk.Frame(self.root, bg=BG)
        head.pack(fill="x", padx=16, pady=(14, 8))
        # Brand: the real HookIP logo image next to the title. The old
        # '⚓' text symbol rendered as an empty box (tofu) on font stacks
        # without the glyph — a bundled PNG cannot fail to exist.
        self._brand_img = None
        try:
            # the header brand follows the build variant: orange for the
            # local test build, the published blue otherwise
            brand = "hookip_test_32.png" if _test_build() else "hookip_32.png"
            self._brand_img = tk.PhotoImage(
                file=resource_path(os.path.join("assets", brand)))
            brand_lbl = tk.Label(head, image=self._brand_img, bg=BG)
            brand_lbl.pack(side="left")
            name_lbl = tk.Label(head, text="HookIP",
                                font=("Segoe UI Semibold", 18),
                                bg=BG, fg=FG)
            name_lbl.pack(side="left", padx=(6, 0))
        except (tk.TclError, OSError):
            brand_lbl = name_lbl = tk.Label(
                head, text="⚓ HookIP", font=("Segoe UI Semibold", 18),
                bg=BG, fg=FG)
            brand_lbl.pack(side="left")   # fallback keeps the old look
        # brand tip: the version/variant one-liner the title bar carries
        # (tray-hidden users never see the title bar; a hover answers
        # 'which build is this?')
        _brand_tip_text = (
            f"HookIP v{__version__}{_title_tag()}\n"
            "A local, on-device proxy: fragments TLS handshakes so "
            "deep-packet-inspection can't read site names, and serves "
            "DNS-over-HTTPS so lookups can't be blocked or spoofed. "
            "Nothing leaves your machine except the sites you visit.")
        Tooltip(brand_lbl, _brand_tip_text)
        Tooltip(name_lbl, _brand_tip_text)
        self.status_pill = tk.Label(head, text="● Stopped", font=("Segoe UI Semibold", 11),
                                    bg=BG, fg=MUTED)
        self.status_pill.pack(side="left", padx=16)
        # animated while running: a gentle two-tone pulse on the status
        # pill (one 800 ms timer, cancelled the instant the proxy stops)
        self._pill_pulse_after = None
        self._pill_phase = 0
        self._bypass_state = False   # live system proxy is NOT ours
        self._bypass_seen = 0
        self._last_bytes_t = 0.0     # last traffic change (busy grace)
        Tooltip(self.status_pill,
                "Proxy state: '● Running' means Windows traffic goes through "
                "HookIP right now; '● Stopped' means direct connection.")
        self.port_badge = tk.Label(head, text=f"127.0.0.1:{self.cfg.port}",
                                   font=("Consolas", 10), bg="#202634", fg=MUTED,
                                   padx=10, pady=3)
        self.port_badge.pack(side="left")
        self._header_narrow = False
        head.bind("<Configure>", self._reflow_header, add="+")
        self._resize_until = 0.0
        self._resize_after = None
        self._move_until = 0.0
        self._move_after = None
        self._tab_switch_until = 0.0
        try:
            self._last_root_size = (int(self.root.winfo_width()),
                                    int(self.root.winfo_height()))
        except (tk.TclError, AttributeError):
            self._last_root_size = None
        # NOTE: `bind()` without add="+" REPLACES an existing Tcl binding
        # for that sequence on that widget - every Configure handler below
        # is additive so a second one cannot silently kill the first.
        try:
            self.root.bind("<Configure>", self._on_root_configure,
                           add="+")
            # WINDOW-MANAGER EVENTS Windows 10/11 deliver instead of (or
            # in addition to) Configure on restore, maximize and monitor
            # moves: a present pass here catches the frames where Tk's
            # Configure never fired (the "sometimes blank after restore"
            # report). Coalesced, never per event.
            self._present_after = None
            self.root.bind("<Map>", self._on_window_present, add="+")
            self.root.bind("<Visibility>", self._on_window_present, add="+")
        except (tk.TclError, AttributeError):
            pass
        self.root.after(80, self._reflow_header)
        Tooltip(self.port_badge,
                "The local port Windows is (or will be) pointed at. Follows "
                "the port field in Settings live while the proxy is off.")
        # ACTION CLUSTER: Restore and Start/Stop used to be packed
        # independently at the right edge. Their widths change with state
        # ("Starting…"/"Stop"), so at some DPI/width combinations the two
        # buttons visually collided. One frame with explicit spacing keeps
        # a fixed gutter between them at every size.
        self.head_actions = tk.Frame(head, bg=BG)
        # PACK ORDER DECIDES THE RIGHT EDGE: the LAST packed widget sits
        # OUTERMOST. The pills/status used to be packed after this frame, so
        # they landed 28 px right of it and BOTH buttons were pushed left
        # under the "● Stopped" pill (the overlap users saw). Pack the
        # cluster after them once they exist (see the re-pack below).
        # BOTH buttons live in a GRID, not pack: a Button without a fixed
        # width resizes to its text, and "⏳ Starting…" / "⏹ Stop" is much
        # narrower than "▶  Start" (padding is inside the width). With pack,
        # the frame shrank on Start and the neighbour slid left — the
        # overlap users saw was the layout, not a draw-order glitch. Grid
        # columns + a minimum width keep the two slots fixed at every state.
        # ONE PADDING for every state: the start button used to keep
        # padx=10/pady=8 while its DISABLED "Starting…" state and the
        # Restore neighbour used different paddings, so the label shifted
        # inside the button between states (and the two buttons sat on
        # different baselines - the ragged header in the report screenshot).
        _pad_x, _pad_y = 10, 8
        _btn_w = 21
        self.start_btn = tk.Button(self.head_actions, text="▶  Start",
                                   command=self.toggle,
                                   width=_btn_w,
                                   font=("Segoe UI Semibold", 12), bd=0,
                                   cursor="hand2", bg=BTN_OK, fg="white",
                                   activebackground=BTN_OK_HI,
                                   activeforeground="white",
                                   padx=_pad_x, pady=_pad_y)
        self.start_btn.grid(row=0, column=1, sticky="e")
        self.restore_btn = tk.Button(self.head_actions,
                                     text="↻  Restore internet",
                                     command=self._manual_restore,
                                     width=_btn_w + 2,
                                     font=("Segoe UI Semibold", 12), bd=0,
                                     cursor="hand2",
                                     bg="#202634", fg=FG,
                                     padx=_pad_x, pady=_pad_y,
                                     activebackground="#2a3244",
                                     activeforeground=FG)
        self.restore_btn.grid(row=0, column=0, sticky="e", padx=(0, 18))
        # NO column minsize: the buttons already have fixed widths, so the
        # grid is sized by their requested size. An explicit minsize made the
        # frame wider than its contents and sticky="e" parked both buttons
        # 42 px to the LEFT, running into the status pill.
        self.start_tip = Tooltip(
            self.start_btn,
            "▶ Turn the proxy on: fragments TLS handshakes so DPI can't read "
            "the site name, and points Windows at HookIP.\n"
            "Also sends a 'protecting you' notification.")
        Tooltip(self.restore_btn,
                "Rescue button. If HookIP crashed and Windows is still pointed "
                "at it, this restores your previous connection — with a "
                "confirmation notification. While running it stops the proxy.")
        self.update_pill = tk.Label(head, text="", font=("Segoe UI", 10),
                                    bg=BG, fg=MUTED, cursor="hand2", padx=6)
        self.update_pill.pack(side="right", padx=(0, 4))
        self.update_pill.bind("<Button-1>", self._update_pill_click)
        Tooltip(self.update_pill,
                "Update banner: '⬆ vX' means a newer HookIP is out (click to "
                "open the release page). '✓ vX' means you are up to date.")
        # VPN pill: hidden until a VPN is detected (best-effort, cached in
        # hookip.vpn). Honest WHY: with a full-tunnel VPN up, HookIP's
        # fragmentation/DoH are redundant — the user should know that.
        self.vpn_pill = tk.Label(head, text="", font=("Segoe UI", 10),
                                 bg="#202634", fg=MUTED, padx=8, pady=3)
        # base tooltip exists from the first paint; a detected VPN only
        # set_text()es it (the old build-time omission meant the pill —
        # whenever detection said 'off' or had not run yet — had NO tip,
        # breaking the 'tooltips everywhere' promise)
        self.vpn_tip = Tooltip(
            self.vpn_pill,
            "VPN pill: appears when a VPN is detected — with a "
            "full-tunnel VPN up, HookIP's fragmentation and secure DNS "
            "are redundant and its direct DoH queries are hidden by the "
            "VPN. Hidden when no VPN (or a switched-off one) is found.")
        # after the window paints — on a WORKER thread: detect() spawns
        # subprocesses (tasklist, warp-cli) and must never run on the UI
        # thread, where a hung probe could freeze the window
        self.root.after(1500, lambda: threading.Thread(
            target=self._refresh_vpn_pill, daemon=True).start())
        # the recurring re-arm lives ENTIRELY on the main thread: after
        # schedules the loop, the loop (main thread) re-schedules itself
        # and spawns each detection worker (30 s cadence: fast enough to
        # notice the user switching a VPN on or off)
        self._last_vpn_state = None      # transition baseline (set by worker)
        self.root.after(30 * 1000, self._vpn_refresh_loop)
        # NOW pack the action cluster: packed LAST it becomes the OUTERMOST
        # right-hand widget, so the buttons occupy the true right edge and
        # the pills/status to the LEFT of them — never underneath.
        self.head_actions.pack(side="right", padx=(8, 0))
        # flat-button hover feedback (header buttons)
        for btn, hot, cold in ((self.restore_btn, "#2a3244", "#202634"),):
            btn.bind("<Enter>", lambda e, b=btn, c=hot: b.configure(bg=c), add="+")
            btn.bind("<Leave>", lambda e, b=btn, c=cold: b.configure(bg=c), add="+")

        # STATUS BAR: session warning/error counters, always visible -
        # "did something new go wrong?" without opening the Activity log.
        # Clicking a count jumps to that filtered view. Packed BEFORE the
        # notebook so the expanding tab area never clips it.
        # The bar carries THREE live facts a user actually checks: proxy
        # state + port, session traffic, and the warn/error counters. On a
        # narrow window the optional traffic segment is hidden FIRST so
        # the clickable counters are never clipped or pushed off-screen.
        self.statusbar = tk.Frame(self.root, bg=BG)
        self.statusbar.pack(side="bottom", fill="x", padx=14, pady=(0, 6))
        self._status_last = None
        self.proxy_stat = tk.Label(
            self.statusbar, text="Proxy: stopped", bg=BG, fg=MUTED,
            font=("Segoe UI", 9), cursor="hand2")
        self.proxy_stat.pack(side="left")
        Tooltip(self.proxy_stat,
                "Proxy state and local port. Click to start or stop the "
                "proxy - the same action as the Start / Stop button.")
        self.proxy_stat.bind("<Button-1>", lambda _e: self._status_proxy_click())
        self.traffic_stat = tk.Label(
            self.statusbar, text="", bg=BG, fg=MUTED,
            font=("Segoe UI", 9), cursor="hand2")
        self.traffic_stat_tip = Tooltip(
            self.traffic_stat,
            "Live throughput (per second, updated with the graph) and the "
            "session totals. Click to open the Activity log (all levels).")
        self.traffic_stat.bind(
            "<Button-1>", lambda _e: self._show_status_log("Everything"))
        self.warn_stat = tk.Label(
            self.statusbar, text="Warnings 0", bg=BG, fg=MUTED,
            font=("Segoe UI", 9), cursor="hand2")
        self.warn_stat.pack(side="right")
        Tooltip(self.warn_stat,
                "Session warnings. Click to open the Activity log filtered "
                "to warnings and above — useful when a site stops working "
                "and you want to see what changed.")
        self.warn_stat.bind(
            "<Button-1>",
            lambda _e: self._show_status_log("Warnings and above"))
        # SEPARATOR ORDER: right-side packing puts the FIRST packed widget
        # at the far right, so the dot must be packed BETWEEN the two
        # counters - the old order rendered "· Errors 0 Warnings 0" with a
        # dangling dot on the left edge of the group.
        tk.Label(self.statusbar, text="·", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="right", padx=2)
        self.err_stat = tk.Label(
            self.statusbar, text="Errors 0", bg=BG, fg=MUTED,
            font=("Segoe UI", 9), cursor="hand2")
        self.err_stat.pack(side="right", padx=(0, 4))
        Tooltip(self.err_stat,
                "Session errors. Click to open the Activity log filtered "
                "to errors only.")
        self.err_stat.bind("<Button-1>",
                           lambda _e: self._show_status_log("Errors only"))

        # "NoFocus.TNotebook": the derived notebook style whose tab layout
        # has no focus element, so clicking/focusing a tab paints no box
        # around its label (see _style). A plain ttk.Notebook() would fall
        # back to clam's ring.
        nb = ttk.Notebook(self.root, style="NoFocus.TNotebook")
        nb.pack(fill="both", expand=True, padx=12, pady=(0, 10))
        self.nb = nb
        # LAZY TABS (fresh-device launch): the Dashboard is visible at
        # open. The other three tabs exist as EMPTY frames from the start
        # (the tab headers must be there for the user to click) and their
        # CONTENT is built the first time that tab is selected
        # (_on_tab_changed). A tab that is never opened is never built:
        # ~0.2-0.4 s of widget construction per hidden tab happens after
        # the window is on screen, not before it.
        # The Dashboard frame itself is created ONCE, in the dashboard
        # section below — an earlier draft added it here too, and the
        # notebook then had TWO 'Dashboard' tabs with the selected first
        # one EMPTY (the real widgets lived in the second).
        self._built_tabs = {"dash"}
        # Dashboard tab FIRST (tab order matters — the notebook keeps
        # insertion order): the frame is created here and its content is
        # built in the dashboard section below, same _build() pass
        dash = ttk.Frame(nb, style="Card.TFrame", padding=12)
        nb.add(dash, text=" Dashboard ")
        self._dash_tab = str(dash)
        for key, label in (("logf", " Activity log "),
                           ("setf", " Settings "),
                           ("diagf", " Diagnostics "),
                           ("faqf", " FAQ ")):
            holder = ttk.Frame(nb, style="Card.TFrame", padding=0)
            nb.add(holder, text=label)
            setattr(self, "_" + key + "_holder", holder)
            if key == "logf":
                self._log_tab = str(holder)
            if key == "diagf":
                self._diag_tab = str(holder)
        self._tab_builders = {"logf": self._build_log_tab,
                              "setf": self._build_settings_tab,
                              "diagf": self._build_diag_tab,
                              "faqf": self._build_faq_tab}
        # Notebook tab headers: plain Tooltips can't target a tab — this
        # helper shows a description when the cursor hovers a tab
        try:
            NotebookTips(nb, [
                "Dashboard — connection totals, live throughput graph and "
                "the list of sites HookIP resolved today.",
                "Log — everything HookIP did, color-coded. 'Save log…' "
                "exports the complete decrypted file for bug reports.",
                "Settings — port, fragmentation strategy, system proxy mode, "
                "secure DNS, upstream proxy, excluded domains.",
                "Diagnostics — one-click checks: DNS resolvers, real tunnel "
                "test, system/antivirus state, plus a copyable report.",
                "FAQ — the questions users actually ask, searchable, straight "
                "from FAQ.txt: read it or copy it without leaving HookIP.",
            ])
        except Exception:
            pass
        # LAZY TABS: the Diagnostics pump starts unconditionally (it
        # drains the queue even before the tab's Treeview exists); the
        # ACTIVITY LOG content is built ~60 ms after launch (the pump
        # renders into it from the first seconds) — after the window has
        # painted. Settings/Diagnostics build when first clicked.
        nb.bind("<<NotebookTabChanged>>", self._on_tab_changed, add="+")
        try:
            # 400 ms: the Dashboard's first paint MUST happen before the
            # log tab's widgets are built (the first update() otherwise
            # absorbed the build — measured ~230 ms of pre-paint stall,
            # most of it a font load). A drained-later log is invisible:
            # entries buffer in Log._buf until the pump renders them.
            # The comma-tuple lambda added 'logf' to _built_tabs EVEN IF
            # the build raised — an empty, never-retried tab. Real
            # method, success-ordered like _on_tab_changed.
            self.root.after(400, self._late_build_log_tab)
            try:
                self.root.after(6 * 60 * 60 * 1000, self._purge_logs_loop)
            except (tk.TclError, RuntimeError):
                pass
        except Exception:
            self._built_tabs.add("logf")
        # Build Settings during idle too: its ~200-widget first build used
        # to block the main thread on the first tab click ("action lag").
        self.root.after(1200, self._late_build_settings_tab)
        self.root.after(1600, self._late_build_diag_tab)
        # diag pump starts unconditionally (it drains a queue even before
        # the tab's Treeview exists — the pump guards on the widget)
        _schedule_diag(self, 300)

        # dashboard --------------------------------------------------------
        # (the frame was created and added as the FIRST tab above — its
        # content builds here, in the same _build() pass)
        self.dash_vars = {}
        self._dash_colors = {}   # dashboard key -> (lit, normal) colors
        self._stat_flash_after = {} # key -> after id (value-change flash)
        self._dash_card_surfaces = []  # launch bloom: (card, labels, final bg)
        self._compact_ui = bool(getattr(self, "_display", {}).get("compact", False))
        # COMPACT DISPLAY (150% / short laptop): the fixed dashboard stack
        # is taller than the work area, which used to push Top domains
        # below the screen with no way to reach it. Wrap it in a scroll
        # canvas only in compact mode; normal desktops keep the expand-
        # to-fill dashboard.
        dash_body = dash
        if self._compact_ui:
            holder = tk.Frame(dash, bg=PANEL)
            holder.pack(fill="both", expand=True)
            dcanvas = tk.Canvas(holder, bg=PANEL, highlightthickness=0, bd=0)
            # arrow_h=0: this bar's arrows must behave like its trough -
            # the page is driven by _dwheel, and the dashboard is the one
            # place where an arrow means "scroll the whole page"
            dsb = self._vscrollbar(holder, dcanvas, arrow_h=0)
            dsb.pack(side="right", fill="y")
            dcanvas.pack(side="left", fill="both", expand=True)
            dash_body = tk.Frame(dcanvas, bg=PANEL)
            _dwin = dcanvas.create_window((0, 0), window=dash_body,
                                          anchor="nw")

            # RESIZE COALESCING: every Configure used to reconfigure the
            # canvas item and recompute bbox("all") synchronously. A drag
            # fires hundreds of Configure events; each layout pass walked
            # the whole dashboard and the window felt frozen. Apply the
            # width once per short idle and skip no-op widths.
            _dlast_w = [0]
            _dfit_after: list[str | None] = [None]
            _dsync_after: list[str | None] = [None]
            _dpending_w = [0]

            def _dsync(_e=None):
                if _dsync_after[0] is not None:
                    return
                def _apply_sync():
                    _dsync_after[0] = None
                    try:
                        dcanvas.configure(scrollregion=dcanvas.bbox("all"))
                    except (tk.TclError, RuntimeError):
                        pass
                try:
                    _dsync_after[0] = self.root.after(120, _apply_sync)
                except (tk.TclError, RuntimeError):
                    _apply_sync()

            def _dfit(e):
                w = max(1, e.width)
                if w == _dlast_w[0]:
                    return
                _dlast_w[0] = w
                _dpending_w[0] = w
                # Same 30 ms tracking window as Settings: no per-pixel
                # full re-layout, but never the 150 ms stale-width jump.
                if _dfit_after[0] is not None:
                    return
                def _apply_fit():
                    _dfit_after[0] = None
                    try:
                        dcanvas.itemconfigure(_dwin, width=_dpending_w[0])
                    except (tk.TclError, RuntimeError):
                        return
                    _dsync()
                try:
                    _dfit_after[0] = self.root.after(30, _apply_fit)
                except (tk.TclError, RuntimeError):
                    _apply_fit()

            def _dwheel(e):
                # Windows deltas are 120 per notch and the canvas scrolls
                # in PIXELS: a fixed -1 was one pixel - a notch barely
                # moved the page.
                _n = getattr(e, "num", 0)
                _up = (_n == 4) or (not _n and getattr(e, "delta", 0) > 0)
                dcanvas.yview_scroll(
                    (-60 if _up else 60), "units")
                return "break"

            # THE PAGE MUST KNOW IT IS LONGER THAN THE WINDOW: a page
            # fitted at the full height (the tabs were not laid out yet)
            # kept a scrollrange no taller than its canvas, so the wheel -
            # and both axes of it - had nothing to do. Recomputed on every
            # body and canvas resize.
            def _dregion(_e=None):
                try:
                    dcanvas.configure(scrollregion=dcanvas.bbox("all"))
                except (tk.TclError, RuntimeError):
                    pass

            # _dregion is defined ABOVE on purpose: a helper bound
            # before its own definition is a NameError inside the Tk
            # callback and the scroll range is silently never recomputed.
            dash_body.bind("<Configure>", _dsync, add="+")
            dash_body.bind("<Configure>", _dregion, add="+")
            dcanvas.bind("<Configure>", _dfit, add="+")
            dcanvas.bind("<Configure>", _dregion, add="+")
            # ONE GESTURE, BOTH AXES over the compact page, armed late in
            # the build so every card exists: a wheel over a card, a label
            # or the blank gap moves it, Shift/Alt go sideways when a wide
            # table made the page scrollable, Ctrl is 3x.
            self._bind_dash_page(dcanvas, dash_body)
            self._dash_canvas = dcanvas
        row = tk.Frame(dash_body, bg=PANEL)
        row.pack(fill="x")
        # 3x2 responsive grid: the old six cards were packed left at a
        # fixed width and left half the dashboard empty. Equal columns
        # fill the window and line up at every supported width.
        for _c in range(3):
            row.columnconfigure(_c, weight=1, uniform="stat")
        self._stat_card(row, "connections", "Total connections", 0)
        self._stat_card(row, "active", "Active now", 0)
        self._stat_card(row, "down", "Data received", "0 B")
        self._stat_card(row, "up", "Data sent", "0 B")
        self._stat_card(row, "failed", "Proxy failures", 0)
        self._stat_card(row, "blocked", "DNS blocked", 0)
        tk.Label(dash_body, text="Throughput (last 3 min)", bg=PANEL, fg=ACCENT).pack(anchor="w", pady=(10, 2))
        self.spark = tk.Canvas(dash_body, height=62 if self._compact_ui else 86, bg="#0d1017", highlightthickness=0)
        self.spark.pack(fill="x")
        # Resizing the window changes the sparkline width. Without this the
        # stopped/idle text kept its OLD center coordinate until the next
        # 1-second dashboard tick, so it looked right-shifted/clipped after
        # a resize. Redraw once per short idle, not per Configure pixel.
        self._spark_resize_after = None

        def _spark_resized(_e=None):
            if self._spark_resize_after is not None:
                return
            # WIDTH ONLY: a window MOVE can emit a canvas Configure with the
            # same size. Redrawing the sparkline there is pure waste; the
            # size key also skips a resize that ends at the same geometry.
            try:
                size = (self.spark.winfo_width(),
                        self.spark.winfo_height())
            except (tk.TclError, AttributeError):
                size = (0, 0)
            if size == getattr(self, "_spark_size", None):
                return
            self._spark_size = size
            def _redraw():
                self._spark_resize_after = None
                try:
                    self._draw_spark()
                except (tk.TclError, RuntimeError):
                    pass
            try:
                self._spark_resize_after = self.root.after(45, _redraw)
            except (tk.TclError, RuntimeError):
                _redraw()

        self.spark.bind("<Configure>", _spark_resized, add="+")
        Tooltip(self.spark,
                "Down/up traffic per second over the last 3 minutes\n"
                "(green = received, blue = sent). Shows 'now' and 'peak' "
                "rates while running; a 'stopped' note when off.")
        # Secure-DNS live badge: the one thing the dashboard never showed
        # — whether encrypted resolution is actually happening, or the
        # network has knocked DoH down and plaintext DNS is serving the
        # lookups (the exact condition whose WARNs used to be the only
        # signal, buried in the log).
        self.doh_badge = tk.Label(dash_body, text="Secure DNS: stopped",
                                  bg=PANEL, fg=MUTED, font=("Segoe UI", 9))
        self.doh_badge.pack(anchor="w", pady=(3, 0))
        self.doh_tip = Tooltip(self.doh_badge,
                "Live Secure-DNS health. Stopped: the proxy is off, so no "
                "DoH lookups are being made. Green: encrypted DoH "
                "resolution is active. Amber: DoH is unreachable on this network and "
                "lookups are served by plaintext DNS the network can read "
                "or forge. A tamper count means sudden NXDOMAINs appeared "
                "for domains that resolved normally minutes earlier.")
        tk.Label(dash_body, text="Top domains this session", bg=PANEL, fg=ACCENT).pack(anchor="w", pady=(10, 2))
        cols = ("domain", "conns", "up", "down")
        self.dom_tree = ttk.Treeview(dash_body, columns=cols, show="headings", height=5 if self._compact_ui else 6)
        for cid, text, w, minw in (
                ("domain", "Domain", 320, 150),
                ("conns", "Conns", 60, 45),
                ("up", "Sent", 80, 55),
                ("down", "Received", 90, 65)):
            self.dom_tree.heading(cid, text=text)
            self.dom_tree.column(cid, width=w, minwidth=minw, anchor="w",
                                 stretch=(cid == "domain"))
        dom_sb_y = self._vscrollbar(dash_body, self.dom_tree)
        dom_sb_y.pack(side="right", fill="y", pady=(6, 0))
        # The BAR's wheel/arrow handling comes from _vscrollbar (3 rows
        # for a Treeview in line mode); a private -3 here stacked on top
        # of it, so one notch moved six rows and one key press of the
        # arrows moved three.
        self.dom_tree.pack(fill="both", expand=True)
        self.dom_empty = tk.Label(
            self.dom_tree,
            text="No domains yet — start HookIP and browse normally.",
            bg="#0d1017", fg=MUTED, font=("Segoe UI", 9),
            justify="center", wraplength=360)
        self.dom_empty.place(relx=0.5, rely=0.55, anchor="center")
        # No horizontal scrollbar: the numeric columns have real minimum
        # widths, the domain column absorbs extra width, and the row
        # tooltip still exposes a clipped long hostname. Removing the
        # always-visible bar saves a row of height and visual noise.

        def _dom_row_text(iid):
            """Row tip: the row's full numbers on one readable line — the
            columns clip (long domains especially), the tooltip doesn't."""
            try:
                vals = self.dom_tree.item(iid, "values")
            except (tk.TclError, RuntimeError):
                return ""
            if not vals or len(vals) < 4:
                return ""
            host, conns, up_s, down_s = (str(v) for v in vals[:4])
            return (f"{host} — {conns} connection(s)\n"
                    f"sent {up_s} · received {down_s}")

        # per-row tips REPLACE the whole-tree tip (two tip systems on one
        # widget would overlap); the generic description lives in the
        # default_text shown when hovering headers/empty space
        TreeviewTips(
            self.dom_tree, _dom_row_text,
            default_text="The sites your apps used most this session, "
                         "ranked by traffic — updates live while the "
                         "proxy runs. Hover a row for its exact numbers.")
        self._dash_ready = True
        # THE STATUS TICK STARTS HERE, NOT WITH THE BAR: every label it
        # touches exists by now, so its first pass cannot land on a
        # half-built bar (`proxy_stat` is assigned several blocks after the
        # old start timer).
        try:
            self.root.after(1200, self._statusbar_tick)
        except (tk.TclError, RuntimeError):
            pass

    def _build_faq_tab(self):
        """FAQ tab contents: the shipped FAQ.txt, searchable, built lazily.

        ONE SOURCE: info.txt is read at run time from the copy next to the
        executable, so the tab and the GitHub copy can never disagree."""
        from . import faq as _faq
        host = self._faqf_holder
        for w in host.winfo_children():
            w.destroy()
        self._faq_entries = _faq.entries()
        self._faq_path = _faq.faq_path() or ""
        bar = tk.Frame(host, bg=PANEL)
        bar.pack(fill="x", pady=(0, 4))
        tk.Label(bar, text="Search:", bg=PANEL, fg=MUTED).pack(side="left")
        self.faq_search = tk.Entry(bar, bg="#11151d", fg=FG, bd=0,
                                   insertbackground=FG, width=32,
                                   selectbackground=faq.SEL_BG,
                                   selectforeground=SELECT_FG,
                                   # NO FOCUS RING: a bare tk Entry draws
                                   # Tk's BLACK ring, and the ACCENT / grey
                                   # colours tried next still painted a box
                                   # the moment the field got focus. The 1 px
                                   # edge is now the SAME colour focused or
                                   # not, so focus draws nothing new - the
                                   # caret already shows where typing goes.
                                   relief="flat", highlightthickness=1,
                                   highlightbackground="#2f3a50",
                                   highlightcolor="#2f3a50")
        self.faq_search.pack(side="left", padx=(6, 10))
        Tooltip(self.faq_search,
                "Type a word to filter the FAQ live (for example 'teams', "
                "'vpn', 'logs'). Esc clears it and shows every answer again.")
        self.faq_search.bind("<KeyRelease>", lambda _e: self._faq_fill(),
                             add="+")
        self.faq_search.bind("<Escape>", lambda _e: self._faq_clear_all(),
                             add="+")
        self.faq_count = tk.Label(bar, text="", bg=PANEL, fg=MUTED,
                                  font=("Segoe UI", 9))
        self.faq_count.pack(side="left")
        copy_btn = tk.Button(bar, text="Copy all", command=self._faq_copy,
                             bg="#202634", fg=FG, bd=0, padx=10, pady=1,
                             activebackground="#2a3244", activeforeground=FG,
                             cursor="hand2", font=("Segoe UI", 8))
        copy_btn.pack(side="right")
        Tooltip(copy_btn,
                "Copy the whole FAQ (every answer, plain text) to the "
                "clipboard - handy for a report or a chat.")
        # The GitHub button opens the ONLINE copy of the same file, so a
        # reader can share a link or read it without the exe.
        open_btn = tk.Button(bar, text="GitHub", command=self._faq_open_url,
                             bg="#202634", fg=FG, bd=0, padx=10, pady=1,
                             activebackground="#2a3244", activeforeground=FG,
                             cursor="hand2", font=("Segoe UI", 8))
        open_btn.pack(side="right", padx=(0, 6))
        Tooltip(open_btn,
                "Open the same FAQ on the GitHub website (FAQ.txt in the "
                "repository) - useful to share a link.")
        pane = tk.Frame(host, bg=PANEL)
        pane.pack(fill="both", expand=True)
        inner = tk.Frame(pane, bg=PANEL)
        self.faq_text = tk.Text(inner, bg=PANEL, fg=FG, bd=0,
                                 highlightthickness=0, relief="flat",
                                 wrap="word", takefocus=1, padx=4, pady=4,
                                 insertbackground=FG,
                                 selectbackground=faq.SEL_BG,
                                 selectforeground=SELECT_FG,
                                 inactiveselectbackground=faq.SEL_BG,
                                 font=("Segoe UI", 9), spacing1=2,
                                 spacing3=7, cursor="arrow")
        sb = self._vscrollbar(inner, self.faq_text, arrow_h=12)
        sb.pack(side="right", fill="y")
        self.faq_text.pack(side="left", fill="both", expand=True)
        inner.pack(fill="both", expand=True)
        self.faq_text.tag_configure("faq_q", foreground=TEAL,
                                    font=("Segoe UI Semibold", 9),
                                    spacing1=12)
        self.faq_text.tag_configure("muted", foreground=MUTED)
        Tooltip(self.faq_text,
                "HookIP's complete FAQ, read from FAQ.txt (shipped beside "
                "the exe). Select text with the mouse to copy an answer; "
                "the file on disk is never modified.")
        for question, answer in self._faq_entries:
            self.faq_text.insert("end", question + "\n", ("faq_q",))
            for line in answer:
                self.faq_text.insert("end", "   " + line + "\n", ("muted",))
            self.faq_text.insert("end", "\n")
        if not self._faq_entries:
            self.faq_text.insert("end", "The FAQ file could not be found.\n",
                                 ("faq_q",))
            for path in _faq.faq_candidates()[:4]:
                self.faq_text.insert("end", "   looked in: " + path + "\n",
                                     ("muted",))
        # SELECTING AN ANSWER SHOULD LOOK LIKE A HIGHLIGHT, not like a
        # different widget (the user's report: a solid blue block over
        # half the page). A `state="disabled"` Text still takes a mouse
        # selection and Ctrl+C copies it to the clipboard - it just
        # refuses focus and editing. Disabling it is what kept the drag
        # from turning the reader into an edit box; the selected span is
        # re-painted in the app's soft teal on top of Tk's navy band (see
        # faq.selection_hooks) so the text stays readable.
        self.faq_text.configure(state="disabled", exportselection=False)
        faq.selection_hooks(self.faq_text)
        # ONE GESTURE, BOTH AXES: the wheel anywhere over the FAQ (the
        # toolbar, the search box, the labels, the blank pane) scrolls
        # this page, and Ctrl makes it 3x - the FAQ reads like an article
        # with long answers.
        self._bind_pane_wheel(host, self.faq_text)
        self._faq_fill()

    def _faq_body(self):
        """The whole FAQ as plain text (the copy button + a filter base)."""
        out = []
        for question, answer in getattr(self, "_faq_entries", []) or []:
            out.append(question)
            out.extend("  " + a for a in answer)
            out.append("")
        return "\n".join(out).rstrip() + "\n"

    def _faq_visible_ranges(self, query):
        """The FAQ entries matching `query` (all of them for '')."""
        from .faq import search_hits
        return search_hits(getattr(self, "_faq_entries", []) or [], query)

    def _faq_fill(self):
        """Live filter: only the matching questions and their answers."""
        try:
            query = self.faq_search.get()
        except (tk.TclError, AttributeError):
            query = ""
        if len((query or "").strip()) < 2:
            query = ""
        hits = self._faq_visible_ranges(query)
        text = getattr(self, "faq_text", None)
        if text is None:
            return
        try:
            text.configure(state="normal")
            text.delete("1.0", "end")
            if not hits:
                text.insert("end", "No FAQ answer matches \"%s\".\n"
                            % (query or "").strip(), ("faq_q",))
                text.insert("end", "   Clear the search box (Esc) to see "
                            "every question again.\n", ("muted",))
            for question, answer in hits:
                text.insert("end", question + "\n", ("faq_q",))
                for line in answer:
                    text.insert("end", "   " + line + "\n", ("muted",))
                text.insert("end", "\n")
            text.configure(state="disabled")
            text.yview_moveto(0.0)
        except (tk.TclError, RuntimeError):
            return
        try:
            total = len(getattr(self, "_faq_entries", []) or [])
            if query:
                self.faq_count.configure(
                    text=f"{len(hits)} of {total} answers")
            else:
                self.faq_count.configure(text=f"{total} answers")
        except (tk.TclError, AttributeError):
            pass

    def _faq_clear_all(self):
        try:
            self.faq_search.delete(0, "end")
        except (tk.TclError, AttributeError):
            pass
        self._faq_fill()
        return "break"

    def _faq_copy(self):
        """Copy the whole FAQ through the async clipboard helper."""
        body = self._faq_body()
        if not body.strip():
            # nothing to copy is a quiet no-op, never a fake "copied"
            self.log.warn("The FAQ is empty - nothing to copy.")
            return
        self._copy_text_ui(
            body, f"FAQ copied to clipboard ({len(body.splitlines())} lines).")
        # same rule as Copy all in the log: copying ends the selection
        faq.clear_selection(self.faq_text)

    def _faq_open_url(self):
        """Open the FAQ on GitHub (the same file) in the default browser."""
        url = f"https://github.com/{App.UPDATE_REPO}/blob/main/FAQ.txt"
        try:
            import webbrowser
            webbrowser.open(url)
            self.log.info("Opened the FAQ on GitHub in your browser.")
        except Exception as exc:   # noqa: BLE001 - a browser is optional
            self.log.warn(f"Could not open the browser: {exc} - the FAQ is "
                          f"online at {url}")

    def _build_log_tab(self):
        """Activity-log tab contents (lazy: built ~60 ms after launch —
        the log pump renders into it from the first seconds)."""
        logf = self._logf_holder
        for w in logf.winfo_children():
            w.destroy()
        bar = tk.Frame(logf, bg=PANEL)
        bar.pack(fill="x", pady=(0, 6))
        # TWO ROWS: the old single row packed Show + Find + four action
        # buttons + the counter into 880 px. At the 760 px minimum the
        # fixed-width neighbours squeezed the Find entry into a sliver
        # and the Logs folder/Save buttons overlapped it. Row 1 owns
        # the inputs, row 2 owns the actions.
        bar_top = tk.Frame(bar, bg=PANEL)
        bar_top.pack(fill="x")
        bar_bot = tk.Frame(bar, bg=PANEL)
        bar_bot.pack(fill="x", pady=(6, 0))
        bar_bot.columnconfigure(1, weight=1)
        # the buttons sit where the log is legible: Copy all / Save log /
        # Open .hlog / Logs folder / Unselect, right to left
        for _c in (2, 3, 4, 5, 6):
            bar_bot.columnconfigure(_c, weight=0)
        tk.Label(bar_top, text="Show:", bg=PANEL, fg=MUTED).pack(side="left")
        self._log_min_rank = 1
        # entries that arrived while the reader was dragging/wheeling the
        # scrollbar: rendered in ONE batch when the gesture ends (the
        # Text must not be re-laid-out mid-scroll — that is the sticky
        # scrollbar feel this queue removes). Bounded with the screen cap.
        self._log_pending = []
        self._log_count_at = 0.0  # count-label throttle (1/s, not 4/s)
        self._log_slow_until = 0.0  # adaptive render back-off after a slow frame
        self._log_fallback_until = 0.0  # long-session pressure: newest-only view
        self._resource_hot = False  # CPU/RAM tuner: tighten heavy UI work
        self._log_filter_after = None  # debounced Find/Show rebuild
        self._log_all = []  # full in-app history for filter/export
        self.log_filter = ttk.Combobox(
            bar_top, state="readonly", width=20,
            values=["Info and above", "Warnings and above", "Errors only",
                    "Everything"])
        # DEFAULT 'Info and above': the per-connection DEBUG flood (every
        # DNS resolve, fragment count and relay close — hundreds of lines a
        # minute) made the Text widget re-layout constantly on a live
        # session, which is exactly the redraw lag users report. Noisy
        # detail stays one click away and always in the session file.
        self.log_filter.current(0)
        self.log_filter.pack(side="left", padx=(6, 8))
        Tooltip(self.log_filter,
                "Filter the on-screen log by importance.\n"
                "'Everything' also reveals per-connection detail — the "
                "busiest stream, kept out of the default view so the "
                "window stays responsive; the log file on disk (.hlog, "
                "encrypted) always keeps it all.")
        self.log_filter.bind("<<ComboboxSelected>>",
                             lambda _e: self._apply_log_filter())
        # text search on top of the level filter — live substring match
        self._log_query = ""
        # 'Find:' WITHOUT the emoji: an SMP emoji forces a Segoe UI
        # Emoji font load on first paint (200-420 ms of UI-thread
        # stall on launch, and seconds cold on weak machines).
        tk.Label(bar_top, text="Find:", bg=PANEL, fg=MUTED).pack(
            side="left", padx=(10, 4))
        self.log_search = tk.Entry(bar_top, bg="#11151d", fg=FG, bd=0,
                                   insertbackground=FG, selectbackground=faq.SEL_BG,
                                   selectforeground=SELECT_FG, width=16,
                                   relief="flat", highlightthickness=1,
                                   highlightbackground="#2f3a50",
                                   # FOCUS RING: a tk widget with a non-zero
                                   # highlightthickness paints Tk's DEFAULT
                                   # BLACK ring around itself once focus
                                   # lands on it. This entry only had the
                                   # background colour, so clicking into
                                   # Find (or focusing it from a tooltip's
                                   # keyboard path) drew a black outline
                                   # inside the dark bar. ACCENT here (and
                                   # then grey) still framed the box the
                                   # moment it got focus - that is the ring
                                   # that was reported, so the focused and
                                   # unfocused edge now share one colour.
                                   highlightcolor="#2f3a50")
        self.log_search.pack(side="left", fill="x", expand=True,
                             padx=(0, 6))
        Tooltip(self.log_search,
                "Show only lines containing this text (e.g. a hostname "
                "or an error word). Leave empty to see everything; "
                "combines with the 'Show' level filter.")
        self.log_search.bind("<KeyRelease>",
                             lambda _e: self._schedule_log_filter())
        # 'jump to latest' appears only when the reader scrolled up
        self.jump_latest = tk.Button(
            bar_top, text="↓ latest", fg=INFO, bg="#202634", bd=0,
            padx=8, pady=2, activebackground="#2a3244",
            activeforeground="#8ab4f8", cursor="hand2",
            command=self._jump_to_latest)
        self.jump_latest.pack(side="right", padx=(6, 0))
        self.jump_latest.pack_forget()
        Tooltip(self.jump_latest,
                "You scrolled up while new lines arrived — click to jump "
                "back to the live tail (it follows again automatically).")
        self.log_count_lbl = tk.Label(bar_bot, text="", bg=PANEL, fg=MUTED)
        self.log_count_lbl.grid(row=0, column=0, sticky="w")
        Tooltip(self.log_count_lbl,
                "Lines shown vs. lines kept in the in-app history. The "
                "encrypted session file on disk always holds every "
                "entry of the session.")
        decrypt_btn = tk.Button(bar_bot, text="Open .hlog…",
                                command=self._decrypt_selected_log,
                                bg="#202634", fg=FG, bd=0, padx=10, pady=3,
                                activebackground="#2a3244",
                                activeforeground=FG, cursor="hand2")
        decrypt_btn.grid(row=0, column=5, sticky="e", padx=(6, 0))
        Tooltip(decrypt_btn,
                "Open any encrypted session log (.hlog) - this session's or "
                "an older one - and save it DECRYPTED next to it. The "
                ".hlog files on disk are unreadable when copied out by "
                "hand: only HookIP can turn them into text. The copy is "
                "redacted (names, paths, credentials) for sharing; a file "
                "from another Windows account reports the lines it could "
                "not decrypt instead of failing silently.")
        save_btn = tk.Button(bar_bot, text="Save log…", command=self._export_log,
                             bg="#202634", fg=FG, bd=0, padx=10, pady=3,
                             activebackground="#2a3244", activeforeground=FG,
                             cursor="hand2")
        save_btn.grid(row=0, column=4, sticky="e")
        Tooltip(save_btn,
                "Save the complete log (every detail, no filter) to a file "
                "— this is a DECRYPTED copy of your browsing history, so "
                "share it only intentionally (e.g. a bug report). The log "
                "is also always written to disk encrypted: "
                f"{self._log_dir}.")
        copy_btn = tk.Button(bar_bot, text="Copy all", command=self._copy_log,
                             bg="#202634", fg=FG, bd=0, padx=10, pady=3,
                             activebackground="#2a3244", activeforeground=FG,
                             cursor="hand2")
        copy_btn.grid(row=0, column=3, sticky="e", padx=(0, 6))
        Tooltip(copy_btn, "Copy the complete log to the clipboard. Also "
                           "drops the current selection.")
        unsel_btn = tk.Button(bar_bot, text="Unselect",
                              command=self._unselect_log,
                              bg="#202634", fg=FG, bd=0, padx=10, pady=3,
                              activebackground="#2a3244",
                              activeforeground=FG, cursor="hand2")
        unsel_btn.grid(row=0, column=6, sticky="e", padx=(6, 0))
        Tooltip(unsel_btn,
                "Clear the highlighted text (Esc in the log does the same). "
                "Mouse clicks cannot do it: Tk keeps a one-character "
                "selection wherever you click, which is why the highlight "
                "looked permanent after Select all + Copy.")
        folder_btn = tk.Button(bar_bot, text="Logs folder",
                               command=self._open_log_folder,
                               bg="#202634", fg=FG, bd=0, padx=10, pady=3,
                               activebackground="#2a3244",
                               activeforeground=FG, cursor="hand2")
        folder_btn.grid(row=0, column=2, sticky="e", padx=(0, 6))
        Tooltip(folder_btn,
                "Open the folder with the encrypted session logs "
                f"({self._log_dir}) in Explorer.")

        logwrap = tk.Frame(logf, bg=PANEL)
        logwrap.pack(fill="both", expand=True)
        # The Text MUST be a CHILD of logwrap. The first version packed it
        # 'in_=logwrap' while its master was still logf — the packer left
        # logwrap ABOVE it in logf's stacking order, and logwrap's opaque
        # background painted over the ENTIRE log: the widget held every
        # entry, the scrollbar worked, and the user saw a perfectly blank
        # pane (the bug in the wild).
        # SELECTION MUST STAY LEGIBLE: without
        # inactiveselectbackground, Win7-style Tk painting greys a selected
        # span when the pane loses focus while the per-line tags still
        # hold their own foreground - a debug line (grey) on a grey
        # selection was unreadable, and the same for the timestamp column.
        # Pinning the inactive selection to the SAME navy makes the
        # SELECT_FG actually apply.
        self.log_text = tk.Text(logwrap, bg="#0d1017", fg=FG, insertbackground=FG,
                          selectbackground=faq.SEL_BG, selectforeground=SELECT_FG,
                          inactiveselectbackground=faq.SEL_BG,
                                font=("Consolas", 9), state="disabled", wrap="none",
                                height=10, cursor="xterm")
        # the same soft highlight as the FAQ reader (see app.faq)
        faq.selection_hooks(self.log_text)
        # Win7-style blue scrollbars, BOTH directions: the log pane had
        # only a horizontal bar (and no vertical at all — long sessions
        # were scroll-by-wheel-only)
        sb_y = self._vscrollbar(logwrap, self.log_text)
        sb_x = self._hscrollbar(logwrap, self.log_text)
        # THE BARS MUST SURROUND THE TEXT, NEVER SIT ON TOP OF IT.
        # Reported: the vertical scrollbar appeared to float in the MIDDLE
        # of the pane - not at its right edge - and the text ran UNDER it.
        # A tk scrollbar that is packed/placed while the pane is still
        # honouring its requested size lands anywhere; so no packer decides
        # this. Both bars are `place`d from the Text's own bounding box, in
        # ordinary flow geometry (the same space where the card is packed),
        # and re-placed on every resize - the text reserves exactly the
        # columns (SB_W) the bar needs.
        App._place_scrollbars(logwrap, self.log_text, (sb_y, sb_x))
        # RESERVED GUTTERS: the text keeps the bar's 13 px free at its right
        # and bottom edge, so a wrapped line never renders underneath the
        # bar (a long word used to show through the translucent groove).
        try:
            self.log_text.configure(yscrollcommand=sb_y.set,
                                     xscrollcommand=sb_x.set)
        except tk.TclError:
            pass
        # SCROLL-ACTIVITY STAMP (the 'scrollbar lag' fix): Tk 9 wheels are
        # PIXEL-granular — the first 2-3 notches up a fat log still read
        # yview()[1] >= 0.98, so the pump's old at-bottom check kept
        # yview_moveto(1.0)-ing DURING the gesture (measured: 20 up-notches
        # yanked back 20 times — the view could never escape the bottom).
        # A scroll stamp gates the follow: new lines wait until the reader
        # stops scrolling (the jump_latest button covers the gap).
        self._log_scroll_at = 0.0
        _logt = self.log_text

        def _stamp(_e=None):
            self._log_scroll_at = time.monotonic()
        # ONE GESTURE, BOTH AXES: the pointer's vertical wheel scrolls the
        # log up/down, Shift (or Alt) moves it left/right, Ctrl is 3x.
        # The stamp on EVERY notch gates the auto-follow: new lines wait
        # until the reader stops scrolling (the pump used to yank the
        # view back to the bottom mid-gesture - the 'scrollbar lag').
        # THE BARS GET EXACTLY ONE HANDLER EACH: _vscrollbar/_hscrollbar
        # already bind the wheel and the arrow buttons (the "aiming the
        # arrows must work" contract), so no per-axis handler is added to
        # them here any more - they follow the same gesture rule.
        self._bind_pane_wheel(logf, _logt)
        for _w in (sb_y, sb_x):
            try:
                _w.bind("<MouseWheel>", _stamp, add="+")
                _w.bind("<Button-4>", _stamp, add="+")  # X11 wheel
                _w.bind("<Button-5>", _stamp, add="+")
            except (tk.TclError, AttributeError):
                pass

        # the bars STAMP on a drag, so the auto-follow never fights a
        # thumb drag (the wheel path stamps in the gesture handler)
        def _sb_y_cmd(*a):
            _stamp()
            _logt.yview(*a)

        def _sb_x_cmd(*a):
            _stamp()
            _logt.xview(*a)
        sb_y.configure(command=_sb_y_cmd)
        sb_x.configure(command=_sb_x_cmd)
        # wrap='none' with NO horizontal scrollbar used to clip long lines
        # (hostnames, error text) — you could see they existed, never read them
        # THE PANES MUST NOT PAINT OVER EACH OTHER - AND THE BARS MUST BE
        # ON THE EDGES. The old order packed the vertical bar FIRST (so it
        # rendered as a stub NEXT TO the text while the text then filled
        # the whole width and ran UNDER it: the "scrollbar floats in the
        # middle of the pane" report), and the bottom bar over the last
        # row. Neither is packed any more: _place_scrollbars puts both
        # exactly on the text box's right and bottom edges and re-places
        # them on every resize, and the text keeps SB_W free on both sides.
        self.log_text.pack(side="left", fill="both", expand=True,
                           padx=(0, App.SB_W))

        Tooltip(self.log_text,
                "Live log view — filtered by the 'Show' selector above. "
                "Use 'Save log…' for the complete unfiltered (decrypted) "
                "file, or 'Open .hlog…' to decrypt a saved session. "
                "Colors: amber = warning, red = error, white = info, "
                "gray = detail; within detail, blue = DoH lookups, "
                "teal = resolves, dimmer gray = per-connection chatter. "
                "'Find' matches get a yellow highlight.")
        # TAG PRIORITY IS CREATION ORDER in Tk: a tag created LATER wins
        # the foreground when two tags cover the same characters. The
        # semantic tags used to be created AFTER the level tags, so a
        # warning that mentioned a resolve/doh/fragment pattern rendered in
        # the semantic colour and lost its amber (a colour mismatch users
        # reported as "warnings look blue"). Create the SEMANTIC tags
        # first, the LEVEL tags after: a line's severity always wins, and
        # the semantic tint applies only to debug/info lines (which have a
        # semantic tag, not a competing level colour).
        #   DoH lookups  = soft blue · resolved IPs = teal · fragment/relay
        #   bookkeeping = dim gray · failures stay amber/red
        self.log_text.tag_configure("ts", foreground=TS)
        self.log_text.tag_configure("doh", foreground=INFO)
        self.log_text.tag_configure("res", foreground=TEAL)
        self.log_text.tag_configure("dim", foreground=DIM)
        self.log_text.tag_configure("connok", foreground="#6ea86e")
        for tag, color in (("info", FG), ("ok", OK), ("warn", WARN),
                           ("error", ERR), ("debug", MUTED)):
            self.log_text.tag_configure(tag, foreground=color)
        # 🔍 Find matches LAST: the highlight must win over every colour —
        # a live filter can hide WHY a line matched, the mark keeps it
        # visible.
        self.log_text.tag_configure("hit", background="#33401f",
                                    foreground="#ffd76a")
        # right-click context menu (copy one line / everything shown,
        # and the HUMAN-VERIFICATION escape hatch: exclude the clicked
        # site so its traffic bypasses HookIP entirely)
        self.log_menu = tk.Menu(self.log_text, tearoff=0)
        self.log_menu.add_command(label="Exclude this site (goes direct)",
                                  command=self._exclude_from_log)
        self._log_menu_site = ""      # site of the last right-clicked line
        self.log_menu.add("separator")
        self.log_menu.add_command(label="Copy line", command=self._copy_log_line)
        self.log_menu.add_command(label="Copy everything shown",
                                  command=self._copy_log_shown)
        self.log_text.bind("<Button-3>", self._show_log_menu)

    def _build_settings_tab(self):
        """Settings tab contents (lazy: built on first open)."""
        _set_t0 = time.perf_counter()
        try:
            self._build_settings_tab_inner()
        finally:
            # a ~200-widget first build on the UI thread: the number that
            # proves or disproves "Settings makes the app hang"
            self._perf_slow("Settings tab build",
                            (time.perf_counter() - _set_t0) * 1000.0, 100.0)

    def _build_settings_tab_inner(self):
        host = self._setf_holder
        for w in host.winfo_children():
            w.destroy()
        self.set_widgets = []
        # The Settings form is taller than the 560 px minimum window (and
        # the extra section headers made it taller still). Put it in a
        # canvas so every control — especially Excluded domains and the
        # settings-file line — stays reachable at any supported size
        # instead of being clipped at the bottom.
        outer = tk.Frame(host, bg=PANEL)
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer, bg=PANEL, highlightthickness=0, bd=0)
        vbar = self._vscrollbar(outer, canvas)
        vbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=PANEL)
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        # A REBUILD MUST RE-FIT: the fit memo is keyed by width only, so a
        # Settings tab that was destroyed and built again (retry, prefetch
        # after a failure) kept the OLD memo and _refit_settings returned
        # early - the NEW canvas never got its width and could show as an
        # empty pane.
        self._settings_fit_w = None
        self._settings_canvas = canvas
        self._settings_window_id = window_id

        # RESIZE COALESCING (same feedback loop as the dashboard): each
        # Configure recomputed the inner bbox and repacked two columns, so
        # dragging the window edge ran a full Settings layout on every
        # mouse pixel. Coalesce to one idle update and skip same-width
        # events.
        _slast_w = [0]
        _sfit_after: list[str | None] = [None]
        _ssync_after: list[str | None] = [None]
        _spending_w = [0]

        def _sync_scroll(_e=None):
            if _ssync_after[0] is not None:
                return
            def _apply_sync(_n=0):
                _ssync_after[0] = None
                try:
                    bb = canvas.bbox("all")
                    if bb is not None:
                        canvas.configure(scrollregion=bb)
                        # CONVERGE, DO NOT GUESS THE DELAY: one form+
                        # re-layout can shift the bbox again (a
                        # wrapped label growing a line), so re-sync
                        # until two measurements agree - bounded to
                        # a few passes so this can never spin.
                        cur = str(canvas.cget("scrollregion")).split()
                        # A wider window RE-FLOWS the form and can
                        # make it SHORTER; a resize sequence must
                        # not settle on the taller, now stale box.
                        if cur[:4] != [str(v) for v in bb][:4]:
                            if _n < 25:
                                _ssync_after[0] = self.root.after(
                                    40, lambda: _apply_sync(_n + 1))
                except (tk.TclError, RuntimeError):
                    pass
            try:
                _ssync_after[0] = self.root.after(120, _apply_sync)
            except (tk.TclError, RuntimeError):
                _apply_sync()

        def _fit_width(event):
            w = max(1, event.width)
            if w == _slast_w[0]:
                return
            # THE STATUS TEXT WRAPS AT THE FORM'S WIDTH, so it must be told
            # again after every real width change - but ONLY then: this used
            # to run before the width memo below, so every <Configure> (a
            # move, a sub-widget resize, its own repack) reconfigured the
            # label and forced a fresh word wrap of a long sentence. That is
            # a full re-layout of a wrapped Label on a window that did not
            # actually change width - measured 10 wrap changes per 10 drag
            # steps on a form whose width never moved.
            _sl = getattr(self, "_diag_status", None)
            if _sl is not None and w != getattr(self, "_diag_wrap_w", None):
                self._diag_wrap_w = w
                try:
                    _sl.configure(wraplength=max(160, w - 16))
                except (tk.TclError, AttributeError):
                    pass
            _slast_w[0] = w
            _spending_w[0] = w
            # TRACK THE DRAG, BUT NOT EVERY PIXEL: 150 ms looked frozen
            # (the form kept its OLD width for the whole gesture); doing
            # a full Settings re-layout on every pixel event is what makes
            # dragging feel heavy. 30 ms + the LAST width is the balance.
            if _sfit_after[0] is not None:
                return
            def _apply_fit():
                _sfit_after[0] = None
                ww = _spending_w[0]
                try:
                    canvas.itemconfigure(window_id, width=ww)
                except (tk.TclError, RuntimeError):
                    return
                _reflow_columns(width=ww)
                if _ssync_after[0] is not None:
                    try:
                        self.root.after_cancel(_ssync_after[0])
                    except (tk.TclError, ValueError):
                        pass
                def _after_fit():
                    _ssync_after[0] = None
                    try:
                        canvas.configure(scrollregion=canvas.bbox("all"))
                    except (tk.TclError, RuntimeError):
                        pass
                try:
                    _ssync_after[0] = self.root.after(40, _after_fit)
                except (tk.TclError, RuntimeError):
                    _after_fit()
            try:
                _sfit_after[0] = self.root.after(30, _apply_fit)
            except (tk.TclError, RuntimeError):
                _apply_fit()

        inner.bind("<Configure>", _sync_scroll, add="+")
        canvas.bind("<Configure>", _fit_width, add="+")
        # THE WHEEL OVER THE WHOLE FORM (both axes) is bound at the end of
        # the build, once every row exists - see _bind_wheel_skip_own.
        setf = inner
        # TWO COLUMNS: Connection options on the left, app behavior on
        # the right. The old single column used barely half the window
        # and made the form unnecessarily tall.
        columns = tk.Frame(setf, bg=PANEL)
        columns.pack(fill="x")
        left = tk.Frame(columns, bg=PANEL)
        left.pack(side="left", fill="both", expand=True, padx=(0, 24))
        right = tk.Frame(columns, bg=PANEL)
        right.pack(side="left", fill="both", expand=True)
        _stacked = False
        # the two-column threshold: measured once, it only moves when a label
        # inside the columns changes text
        _need = None
        # the layout actually applied, and the coalesced repack that
        # applies it (a list so the closure can rebind it)
        _stacked_state = [False]
        _reflow_after: list = [None]
        # when the last reflow decision happened, and what it asked for
        _reflow_seen = [0.0]
        _stacked_want = [False]

        def _reflow_columns(_e=None, width=None):
            nonlocal _stacked
            # THE WIDTH BEING APPLIED WINS. _apply_fit() sets the canvas
            # window width and only THEN asks for a reflow, so
            # canvas.winfo_width() still reports the PREVIOUS size - the
            # layout kept the old column count for one gesture and a window
            # widened past the fit point stayed stacked until the next
            # resize. Callers that know the target pass it in.
            if width is None:
                try:
                    width = canvas.winfo_width()
                except tk.TclError:
                    return
            # STACK WHEN THE COLUMNS DO NOT FIT - measured, not guessed.
            # The request widths are CACHED because they only change when a
            # label's text changes, and asking Tk for them on every Configure
            # was pure overhead during a drag. Measured after the layout fix
            # that made the two columns line up: 401 + 339 px, so 782 is the
            # threshold; a default 820 px window (777 px canvas) lands just
            # under it and stacks.
            nonlocal _need
            if _need is None:
                try:
                    _need = (left.winfo_reqwidth() + right.winfo_reqwidth()
                             + 24 + 18)
                except tk.TclError:
                    _need = 961
            need = _need
            want = width < need
            # ONLY A REAL STATE CHANGE REPACKS. Forgetting the pack(side=...)
            # of one child is what made `winfo_manager()` report "" for the
            # RIGHT column while both frames were laid out correctly, and a
            # probe then re-packed the whole form on every Configure event.
            # The decision is still taken from the width alone.
            #
            # THE DECISION IS COALESCED, NOT THE REPAINT: a width drag fires
            # many <Configure> events and _apply_fit() itself runs again the
            # moment its 30 ms timer fires, so a "skip if a repack is
            # pending" guard only postponed the repack by one frame - the
            # measured cost stayed at ~199 ms per step, i.e. one repack PER
            # EVENT. Decide once per settled width instead; the applied width
            # comes from _fit_width's memo, so a late repack uses the LAST
            # width, never a stale one.
            _now = time.monotonic()
            _settled = _now - _reflow_seen[0] > 0.10
            _reflow_seen[0] = _now
            _stacked_want[0] = want
            # mid-drag (events still arriving): leave it alone
            if not _settled:
                return
            # settled, and the columns are already laid out as asked
            if want == _stacked and _reflow_after[0] is None:
                return

            def _apply_reflow():
                _reflow_after[0] = None
                want_now = _stacked_want[0]
                if want_now == _stacked_state[0]:
                    return
                try:
                    left.pack_forget()
                    right.pack_forget()
                    if want_now:
                        left.pack(fill="x")
                        right.pack(fill="x", pady=(6, 0))
                    else:
                        left.pack(side="left", fill="both", expand=True,
                                  padx=(0, 24))
                        right.pack(side="left", fill="both", expand=True)
                    _stacked_state[0] = want_now
                except tk.TclError:
                    pass
            try:
                _reflow_after[0] = self.root.after(45, _apply_reflow)
            except (tk.TclError, RuntimeError):
                _apply_reflow()

        # PRE-DRAW REFIT HOOK: _after_resize/_pre_apply can apply the real
        # canvas width once a gesture ends, even if the last <Configure>
        # raced the canvas geometry.
        self._settings_canvas = canvas
        self._settings_window_id = window_id
        self._settings_reflow = _reflow_columns
        # the two grids, so a test can assert the row rhythm they share
        self._settings_left_grid = left
        self._settings_right_grid = right

        grid = left

        # ONE row rhythm for both grids (see the note at `grid = right`):
        # a row is body (21/22 px) + exactly 4 px margin, whether it holds
        # a label+control pair or a section header.
        def add_row(label, widget, row):
            tk.Label(grid, text=label, bg=PANEL, fg=MUTED, anchor="e", width=16)\
                .grid(row=row, column=0, sticky="e", padx=(0, 8), pady=0)
            widget.grid(row=row, column=1, sticky="w", pady=0)
            grid.grid_rowconfigure(row, pad=4)
            self.set_widgets.append(widget)

        def add_section(text, row):
            # SECTION HEADERS NEED A GAP ABOVE THEM. With pady=0 the label
            # sat flush against the previous block (measured: "Excluded
            # domains" started 2 px under the exclusions box), so every
            # section read as a label belonging to the row above it. The
            # FIRST section must not pay that tax on top of the tab's own
            # padding.
            tk.Label(grid, text=text, bg=PANEL, fg=ACCENT,
                     font=("Segoe UI Semibold", 10), anchor="w")\
                .grid(row=row, column=0, columnspan=2, sticky="w",
                      pady=(0 if row == 0 else 10, 4))
            grid.grid_rowconfigure(row, pad=4)

        self.port_var = tk.StringVar(value=str(self.cfg.port))
        port_row = tk.Frame(grid, bg=PANEL)
        port_e = ttk.Entry(port_row, textvariable=self.port_var, width=10)
        port_e.pack(side="left")
        self.port_e = port_e
        self.port_hint = tk.Label(port_row, text="", bg=PANEL, fg=WARN,
                                  font=("Segoe UI", 8))
        self.port_hint.pack(side="left", padx=6)
        Tooltip(self.port_hint,
                "Shows the valid range (1–65535) whenever the port field "
                "holds a value outside it — Start stays blocked until the "
                "number is valid again.")
        self.port_avail = tk.Label(port_row, text="", bg=PANEL, fg=MUTED,
                                   font=("Segoe UI", 8))
        self.port_avail.pack(side="left", padx=(2, 0))
        Tooltip(self.port_avail,
                "Live port probe — the SAME exclusive bind Start uses: "
                "'free', 'in use — Start may fail', 'blocked by Windows "
                "(reserved range)', 'well-known port — may clash', or "
                "'in use by HookIP (running)' when the field matches the "
                "running listener. Changing it while running needs "
                "Stop, then Start.")
        fp_btn = tk.Button(port_row, text="Find free", command=self._find_free_port,
                           bg="#202634", fg=FG, bd=0, padx=6, pady=1,
                           activebackground="#2a3244", activeforeground=FG,
                           cursor="hand2")
        fp_btn.pack(side="left", padx=(6, 0))
        self.set_widgets.append(fp_btn)   # disabled while the proxy runs
        Tooltip(fp_btn,
                "Fills the field with a RANDOM free port from the classic\n"
                "9000–9899 band (wider range if that one is exhausted).\n"
                "Every click is a new pick, never the port already in the\n"
                "field. Verified with the same exclusive bind Start uses,\n"
                "and Windows-reserved numbers are skipped. Use when the\n"
                "current port is taken.",
                disabled_text=
                    "Locked while the proxy runs — the port can't change "
                    "while HookIP is listening on it; press ⏹ Stop first.")
        add_section("Connection & protection", 0)
        add_row("Local port", port_row, 1)
        self.set_widgets.append(port_e)   # the frame can't be disabled
        Tooltip(port_e,
                "Local TCP port HookIP listens on (default 8890).\n"
                "Windows is pointed here while the proxy runs.\n"
                "Valid range: 1–65535; must be free when you press Start.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop, change "
                    "the port, then ▶ Start again.")

        self.frag_var = tk.StringVar(value=str(self.cfg.fragment_size))
        frag_row = tk.Frame(grid, bg=PANEL)
        frag_e = ttk.Entry(frag_row, textvariable=self.frag_var, width=10)
        frag_e.pack(side="left")
        self.frag_e = frag_e
        self.frag_hint = tk.Label(frag_row, text="", bg=PANEL, fg=WARN,
                                  font=("Segoe UI", 8))
        self.frag_hint.pack(side="left", padx=6)
        Tooltip(self.frag_hint,
                "Shows the valid range (1–255) whenever the fragment field "
                "holds a value outside it — Start stays blocked until the "
                "number is valid again.")
        add_row("Fragment size", frag_row, 2)
        self.set_widgets.append(frag_e)
        Tooltip(frag_e,
                "Size of each TLS ClientHello fragment in bytes (1–255).\n"
                "2 is the stealthiest (every byte split apart);\n"
                "larger values are faster but easier to spot. Only change\n"
                "this if a network has trouble with the default.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "it (the new size applies on the next Start).")

        self.strategy_var = tk.StringVar(value=self.cfg.strategy)
        strat_c = ttk.Combobox(grid, textvariable=self.strategy_var, width=12,
                               state="readonly",
                               values=["smart", "chunk", "random"])
        add_row("Strategy", strat_c, 3)
        # COALESCED LIVE VALIDATION: trace_add runs the whole validator
        # (rerouting three widgets, the header badge and the Start button)
        # on EVERY keystroke, and the port probe used to bind a socket in
        # the same breath. Defer it to ONE idle tick so a fast typist (or a
        # paste) does the work once instead of N times on the UI thread.
        self.port_var.trace_add("write", self._validate_numeric_fields_deferred)
        self.frag_var.trace_add("write", self._validate_numeric_fields_deferred)
        self._validate_numeric_fields()
        Tooltip(strat_c,
                "How the TLS ClientHello is split to slip past blocking:\n"
                "smart = adaptive, chunk = fixed-size pieces,\n"
                "random = random sizes. Try a different one if a site fails.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop, pick a "
                    "different strategy, then ▶ Start again.")

        self.mode_var = tk.StringVar(value=self.cfg.proxy_mode)
        mode_c = ttk.Combobox(grid, textvariable=self.mode_var, width=12,
                              state="readonly", values=["manual", "pac", "both"])
        add_row("Proxy mode", mode_c, 4)
        Tooltip(mode_c,
                "How Windows is pointed at HookIP:\n"
                "manual = fixed proxy setting (most apps obey).\n"
                "pac = proxy-autoconfig script (some apps prefer it).\n"
                "both = set both at once — the widest app coverage,\n"
                "since both point at the same HookIP listener.",
                disabled_text=
                    "Locked while the proxy runs — Windows must keep "
                    "pointing at the live listener; press ⏹ Stop to "
                    "switch the mode.")

        # Upstream proxy: chain HookIP through another proxy. Empty =
        # direct. Fills the gap for WARP-in-proxy-mode (127.0.0.1:40000),
        # corporate upstreams and local chains — the config key existed
        # (network detection wrote it) but users had no manual control.
        up_row = tk.Frame(grid, bg=PANEL)
        self.upstream_var = tk.StringVar(value=str(getattr(self.cfg, "upstream_proxy", "") or ""))
        add_section("Network & DNS", 5)
        up_e = ttk.Entry(up_row, textvariable=self.upstream_var, width=28)
        up_e.pack(side="top", fill="x")
        self.upstream_e = up_e
        add_row("Upstream proxy", up_row, 6)
        Tooltip(up_e,
                "Chain HookIP through another HTTP proxy before the "
                "internet (empty = direct). Accepts host:port and "
                "user:pass@host:port — e.g. 192.168.1.1:8080 or "
                "user:pass@192.168.1.1:8080.\n"
                "Credentials are sent as Proxy-Authorization to THAT proxy "
                "only and are masked in every log; SOCKS is NOT supported: "
                "HookIP sends plain HTTP CONNECT, and WARP's proxy mode is "
                "SOCKS5 which cannot be chained — use the VPN's "
                "full-tunnel mode instead.\n"
                "Typical use: the network's own mandatory proxy on "
                "restricted Wi-Fi (also detected automatically).\n"
                "If that proxy is DOWN, HookIP can fail over to direct "
                "(checkbox below) so one dead box does not kill the "
                "session.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "the upstream (it applies on the next Start).")
        self.upfailover_var = tk.BooleanVar(
            value=bool(getattr(self.cfg, "upstream_failover", True)))
        upf_c = ttk.Checkbutton(
            up_row, text="dead proxy → try direct",
            variable=self.upfailover_var)
        upf_c.pack(side="top", anchor="w", pady=(2, 0))
        Tooltip(upf_c,
                "When the upstream proxy cannot be reached (3 dead "
                "attempts in a row), skip it and connect directly for "
                "20 s per request until it answers again — the outage "
                "stops killing the whole session.\n"
                "A proxy that REFUSES (auth/filter) never triggers this: "
                "it is alive, and a restricted network still requires "
                "going through it.\n"
                "Off = keep failing closed (traffic only through the "
                "upstream, never around it).",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "the fail-over behavior.")
        self.mvproxy_var = tk.BooleanVar(
            value=bool(getattr(self.cfg, "auto_moving_proxy", True)))
        mv_c = ttk.Checkbutton(grid, text="Follow a moving proxy",
                               variable=self.mvproxy_var,
                               command=self._toggle_auto_moving_proxy)
        add_row("Restricted networks", mv_c, 7)
        Tooltip(mv_c,
                "On restricted Wi-Fi (captive portals, campus/hotel) the\n"
                "network forces its OWN proxy and may swap it or\n"
                "re-address you mid-session. Keep this on and HookIP\n"
                "re-applies its proxy and rebinds the listener instead of\n"
                "silently going dead; it tells you honestly when the\n"
                "network's proxy cannot be used at all.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "it.")

        self.fs_var = tk.BooleanVar(value=self._fullscreen_allowed())
        fs_c = ttk.Checkbutton(
            grid, text="Allow fullscreen / maximize",
            variable=self.fs_var, command=self._toggle_fullscreen)
        add_row("Window", fs_c, 8)
        Tooltip(fs_c,
                "Off (default): the window keeps a fixed frame - no "
                "maximize button, Win+Up and double-clicking the title bar "
                "cannot maximize it, and HookIP never opens fullscreen. It "
                "still resizes by dragging an edge.\n"
                "On: maximize/fullscreen is allowed (View > Maximize, F11 "
                "for fullscreen) and a maximized window is remembered like "
                "any other size.")

        self.doh_var = tk.BooleanVar(value=self.cfg.doh_enabled)
        doh_c = ttk.Checkbutton(grid, text="Use DNS-over-HTTPS (recommended)",
                                variable=self.doh_var)
        add_row("Secure DNS", doh_c, 9)
        Tooltip(doh_c,
                "DNS-over-HTTPS: resolves names over an encrypted, "
                "fragmented connection so DNS itself cannot be blocked or "
                "tampered with. If DoH is unreachable, HookIP falls back "
                "to a stale authenticated answer, then TCP/UDP plain DNS "
                "and finally the Windows resolver — the dashboard badge "
                "turns amber while that happens.\n"
                "Keep this on unless a network requires plain DNS. The "
                "log shows each fallback and recovery (the session .hlog "
                "keeps the full detail).",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop, toggle "
                    "it, then ▶ Start again.")

        # switch the helper's target BEFORE creating the behavior
        # widgets: their PARENT and their grid must both be the right
        # column (the old order parented Verbose log to the left column
        # and gridded it in the right one — overlapping text).
        grid = right
        # ONE ROW RHYTHM FOR BOTH COLUMNS: each row carried pady=3 on both
        # its label and its control, so every row was 6 px taller in the
        # column with more rows. Measured at 808x621: left rows summed to
        # 241 px, right rows to 268 px, and the full-width "Excluded
        # domains" block therefore began 70 px below where the right
        # column actually ended - the ragged form in the field report.
        # One 6 px margin PER ROW instead, identical in both grids.
        grid.grid_rowconfigure(0, pad=0)
        # ROW PARITY WITH THE LEFT COLUMN: the left grid keeps row 0
        # for its continuing "Network & DNS" label, so this column
        # starts one row lower. Without it the right column stood one
        # row taller and the full-width "Excluded domains" block began
        # 70 px below where the right column ended.
        #
        # THIS COLUMN HAS ITS OWN ROW NUMBERS, STARTING AT 2.
        #
        # Row 0 carries the left column's continuing section header, so the
        # right column starts lower - but it used to start at row 1, which
        # is "Local port" in the left grid. Measured in the built app:
        # "App behavior" (y=12) was drawn straight over "Connection &
        # protection" (y=2), and every row below it was numbered one too
        # low, so the bottom of the form shared its slots with left-side
        # rows (a 16 px empty band between "Maintenance" and "Privacy").
        #
        # Rows here must stay ABOVE the left column's "Maintenance" (row 9):
        # that section is gridded into this same frame, so a right-column
        # row number that collides with a left row gets drawn OVER it -
        # which is exactly how "Maintenance" and the DNS checkbox came to
        # share a line.
        add_section("App behavior", 2)
        self.verbose_var = tk.BooleanVar(value=self.cfg.verbose)
        verb_c = ttk.Checkbutton(grid, text="Verbose log",
            variable=self.verbose_var,
            command=self._toggle_verbose)
        add_row("Logging", verb_c, 3)
        Tooltip(verb_c,
            "Shows per-connection detail on screen (DNS timings, ports,\n"
            "fragment counts). Applies IMMEDIATELY, even while the\n"
            "proxy runs; when 'Remember settings' is on the choice is\n"
            "saved at once and survives the next launch. The log FILE\n"
            "always keeps this detail regardless of this switch.")

        self.retention_var = tk.StringVar(
            value=str(getattr(self.cfg, "log_retention_days", 14)))
        ret_row = tk.Frame(grid, bg=PANEL)
        ret_e = ttk.Entry(ret_row, textvariable=self.retention_var, width=8)
        ret_e.pack(side="left")
        self.retention_e = ret_e
        ret_lbl = tk.Label(ret_row, text="days (0 = keep forever)",
                             bg=PANEL, fg=MUTED, font=("Segoe UI", 8))
        ret_lbl.pack(side="left", padx=6)
        self.retention_hint = tk.Label(ret_row, text="", bg=PANEL, fg=WARN,
                                        font=("Segoe UI", 8))
        self.retention_hint.pack(side="left", padx=2)
        add_row("Log retention", ret_row, 4)
        self.set_widgets.append(ret_e)
        Tooltip(ret_e,
            "How long session log files are kept (0–3650 days).\n"
            "0 = keep every log (up to a 2,000-file safety ceiling).\n"
            "14 (default) deletes logs older than two weeks at\n"
        "startup and every six hours. The current session file\n"
            "is never deleted.",
            disabled_text=
            "Locked while the proxy runs — press ⏹ Stop, change "
            "the retention window, then ▶ Start again.")
        Tooltip(self.retention_hint,
            "Shows the valid range (0–3650 days) when the field "
            "is out of range — Start stays blocked until fixed.")
        self.retention_var.trace_add("write",
                                     self._validate_numeric_fields_deferred)
        self.remember_var = tk.BooleanVar(value=self.cfg.remember)
        rem_c = ttk.Checkbutton(grid, text="Remember settings",
                                variable=self.remember_var)
        add_row("Persistence", rem_c, 5)
        Tooltip(rem_c,
                "Save port, fragment size, strategy, mode and the excluded\n"
                f"list to {SETTINGS_PATH}.\n"
                "Off = forget everything when HookIP closes.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "the persistence setting.")

        self.tray_var = tk.BooleanVar(value=self.cfg.minimize_to_tray)
        tray_c = ttk.Checkbutton(grid, text="Hide to tray on close",
                                 variable=self.tray_var)
        add_row("Hide to tray", tray_c, 6)
        Tooltip(tray_c,
                "On: the X button hides HookIP to the system tray and the "
                "proxy keeps running — the tray icon restores it.\n"
                "Off: the X button really exits (stopping the proxy).\n"
                "Minimize is always a normal minimize.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "what the X button does.")

        # Reflect the real registry state, not just the saved preference:
        # the entry can be missing (policy cleanup / exe moved) or present
        # while the config was reset (remember=off). Capture the saved
        # preference before syncing so the launch repair can restore a
        # missing entry the user had opted into.
        self._autostart_pref = bool(getattr(self.cfg, "start_with_windows", False))
        _autostart_on = winproxy.get_autostart()
        self.autostart_var = tk.BooleanVar(value=_autostart_on)
        self.cfg.start_with_windows = _autostart_on
        auto_c = ttk.Checkbutton(
            grid, text="Start with Windows",
            variable=self.autostart_var, command=self._toggle_autostart)
        add_row("Startup", auto_c, 7)

        self.envproxy_var = tk.BooleanVar(value=bool(getattr(self.cfg, "env_proxy", False)))
        envp_c = ttk.Checkbutton(
            grid, text="Route CLI tools",
            variable=self.envproxy_var, command=self._toggle_env_proxy)
        add_row("CLI tools", envp_c, 8)
        # ---- Maintenance (right column) ---------------------------------
        # A RIGHT-COLUMN SECTION IS FINE TITLED AT THE END: this is grid
        # column 1, "App behavior" is column 0, so both headers sit at the
        # same height and read as one set of links.
        # THE WIDGETS ARE LEFT TO THEIR ORIGINAL BLOCK below - moving them
        # up is what referenced `upd` before it existed.
        add_section("Maintenance", 9)
        upd = tk.Frame(grid, bg=PANEL)
        upd_btns = tk.Frame(upd, bg=PANEL)
        upd_btns.pack(side="top", fill="x")
        upd_btn = tk.Button(upd_btns, text="Check for updates",
                            command=lambda: self.check_updates(manual=True),
                            bg="#202634", fg=FG, bd=0, padx=8, pady=3,
                            activebackground="#2a3244", activeforeground=FG,
                            cursor="hand2")
        upd_btn.pack(side="left")
        Tooltip(upd_btn,
                "Checks GitHub Releases for a newer HookIP version.\n"
                "Runs ONLY when you click this (never automatically).\n"
                "When an update is out, a one-click download button "
                "appears here.")
        self._dl_btn = tk.Button(upd_btns, text="⬇ Download", state="disabled",
                                 command=self._download_update,
                                 bg="#202634", fg=FG, bd=0, padx=8, pady=3,
                                 activebackground="#2a3244", activeforeground=FG,
                                 cursor="hand2")
        self._dl_btn.pack(side="left", padx=(6, 0))
        Tooltip(self._dl_btn,
                "Downloads the new HookIP.exe straight from the release "
                "(checksum-verified), then HookIP closes, your internet "
                "settings are restored, and the new version starts "
                "automatically under the same name. Settings are kept.\n"
                "The button is grey until an update is actually found.",
                disabled_text=
                    "No update is available right now (or a check is still "
                    "running) — the button lights up as soon as a newer "
                    "release is detected.")
        self.update_label = tk.Label(upd, text="", bg=PANEL, fg=MUTED,
                                     font=("Segoe UI", 9), anchor="w",
                                     justify="left",
                                     wraplength=self._DIAG_WRAPLENGTH)
        self.update_label.pack(side="top", fill="x", pady=(3, 0))
        Tooltip(self.update_label,
                "Live result of the last update check: 'up to date', "
                "'update available: vX', 'checking…', 'offline — will "
                "re-check later', 'update check failed (HTTP …) — will "
                "retry', 'private repo — works once public', or 'build "
                "ahead of GitHub' for a local build newer than any "
                "published release.")
        add_row("Updates", upd, 10)

        # UNINSTALL: the one job that used to take many manual steps —
        # stop, restore, find the RunOnce entry, find the autostart
        # entry, find the env variables, delete the exe, delete the data
        # folder — in the right order, or a leftover entry kept
        # re-appearing or pointing at a deleted file.
        del_row = tk.Frame(grid, bg=PANEL)
        del_btn = tk.Button(
            del_row, text="Uninstall HookIP…", command=self._uninstall,
            bg="#33202a", fg="#f0a8b2", bd=0, padx=10, pady=4,
            activebackground="#452530", activeforeground="#ffd6dc",
            cursor="hand2")
        del_btn.pack(side="left")
        Tooltip(del_btn,
                "Removes HookIP completely, in one safe order: stops the "
                "proxy and restores your ORIGINAL Windows connection "
                "settings, clears the autostart entry, the crash-cleanup "
                "registration and the CLI-tool env variables, then deletes "
                "the program file and all data (settings, logs, backup) "
                "after HookIP exits. Asks for confirmation first.")
        add_row("Uninstall", del_row, 11)
        Tooltip(envp_c,
                "While HookIP runs, also sets the user environment variables "
                "HTTP_PROXY / HTTPS_PROXY (127.0.0.1:<port>) so CLI tools that "
                "IGNORE the Windows system proxy — git, curl, pip, npm and "
                "friends — connect on restricted networks instead of refusing. "
                "Open a NEW terminal/process after enabling; already-running "
                "shells keep their old environment.\n"
                "Never overwrites values set by another tool, and the entries "
                "are removed again on Stop / exit / crash (never leave a dead "
                "port in your environment). Default OFF because it changes "
                "more than the system proxy.",
                disabled_text=
                    "Locked while the proxy runs — the environment entries "
                    "only change on a Start/Stop cycle; press ⏹ Stop first.")
        Tooltip(auto_c,
                "Launches HookIP when you sign in to Windows (per-user Run "
                "entry — no admin rights needed).\n"
                "The proxy itself stays OFF until you press Start (or use "
                "the tray). Unchecking removes the entry completely.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop to change "
                    "the start-with-Windows entry.")

        # Buttons share the top line; the status text goes BELOW them. The
        # old one-line row (check + status + download) was wider than a
        # half-column and clipped the Download button at the default size.
        # BACK TO THE LEFT COLUMN: Maintenance, Uninstall and Privacy are ONE
        # contiguous block of app-management rows, and every one of them is
        # parented to `grid`, so they must all see the same grid. Lefting
        # them together keeps the two columns ending on the same row (see
        # the row-rhythm note above), which the balance gate asserts.
        grid = left

        # ANONYMOUS ERROR REPORTS: the switch, the queue depth, the exact
        # payload, and delete-my-data - all in ONE row, because a consent
        # you cannot inspect or revoke is not real consent.
        add_section("Privacy", 12)
        _diag_row = tk.Frame(grid, bg=PANEL)
        # ONE LINE OF BUTTONS, AND A WRAPPING STATUS UNDER THEM.
        #
        # The failure text is a full sentence ("Could not reach the
        # reporting server in time. A firewall ... retried automatically.")
        # and it used to sit in the MIDDLE of a single-row pack with the
        # button and the two links beside it, so with a long text the row
        # was wider than the window and the label ran outside it. The
        # buttons now get their own row and the status gets the full width
        # beneath, wrapping at the form's own width.
        _diag_btnrow = tk.Frame(_diag_row, bg=PANEL)
        _diag_btnrow.pack(side="top", fill="x")
        self._diag_btn = tk.Button(
            _diag_btnrow, text="…", command=self._toggle_diag_consent,
            bg="#1f242d", fg=FG, bd=0, padx=10, pady=4,
            activebackground="#2a303b", cursor="hand2")
        self._diag_btn.pack(side="left")
        Tooltip(self._diag_btn,
                "Sends anonymous error reports (crash and failure messages) "
                "so bugs get found and fixed. Only WARN and ERROR lines are "
                "considered, and every web address, file path and e-mail is "
                "removed or replaced by an unreadable code before anything "
                "leaves this PC. Nothing is ever sent unless this is ON.")
        self._diag_preview = tk.Button(
            _diag_btnrow, text="What is sent?", command=self._show_diag_preview,
            bg=PANEL, fg=ACCENT, bd=0, activebackground=PANEL,
            font=("Segoe UI", 9, "underline"), cursor="hand2")
        self._diag_preview.pack(side="left", padx=(10, 0))
        Tooltip(self._diag_preview,
                "Shows the exact message that would be sent, produced by the "
                "same scrubbing code that runs before anything is uploaded.")
        self._diag_clear = tk.Button(
            _diag_btnrow, text="Delete waiting", command=self._clear_diag_queue,
            bg=PANEL, fg=MUTED, bd=0, activebackground=PANEL,
            font=("Segoe UI", 9), cursor="hand2")
        self._diag_clear.pack(side="left", padx=(8, 0))
        Tooltip(self._diag_clear,
                "Deletes every error report still waiting on this PC. "
                "Reports already sent cannot be recalled.")
        # THE STATUS GOES UNDER THE BUTTONS, on its own full-width row, and
        # it WRAPS. Measured with a timed-out uploader at the default
        # 820 px window: the single-line status asked for 956 px and was
        # laid out from x=109, so it ran 245 px past the right edge - "it
        # goes beyond the whole GUI". A Label keeps its one-line requested
        # width unless wraplength is set, and the oversized form then made
        # the canvas scrollregion (961 px) disagree with its own bbox
        # (1728 px), so the right half of the form could not be scrolled to.
        self._diag_status = tk.Label(
            _diag_row, text="", bg=PANEL, fg=MUTED, justify="left",
            anchor="w", wraplength=self._DIAG_WRAPLENGTH)
        self._diag_status.pack(side="top", fill="x", padx=(0, 8), pady=(6, 0))
        add_row("Error reports", _diag_row, 13)
        # AUTO-SEND: how eagerly a queued report leaves the PC. "now" is
        # the default because a report is most useful while the failure is
        # fresh; "hourly" batches it for a metered connection; "manual"
        # waits for the button. Nothing is lost in any mode - the queue
        # holds up to 500 rows and retries.
        _send_row = tk.Frame(grid, bg=PANEL)
        self._diag_send_var = tk.StringVar(
            value={"now": "Immediately", "hourly": "Every 15 min",
                   "manual": "Only when I ask"}.get(
                       getattr(self.diag, "autosend", lambda: "now")(),
                       "Immediately"))
        _send_c = ttk.Combobox(_send_row, textvariable=self._diag_send_var,
                               state="readonly", width=17,
                               values=("Immediately", "Every 15 min",
                                       "Only when I ask"))
        _send_c.pack(side="left")
        _send_c.bind("<<ComboboxSelected>>", self._on_diag_autosend)
        self._diag_send_c = _send_c
        Tooltip(_send_c,
                "When a waiting error report is uploaded.\n"
                "Immediately: a few seconds after the error.\n"
                "Every 15 min: batched, for a metered or slow connection.\n"
                "Only when I ask: nothing is sent until you press Send now.\n"
                "In every mode the reports wait safely on this PC.")
        self._diag_send_now = tk.Button(
            _send_row, text="Send now", command=self._flush_diag_queue,
            bg=PANEL, fg=ACCENT, bd=0, activebackground=PANEL,
            font=("Segoe UI", 9, "underline"), cursor="hand2")
        self._diag_send_now.pack(side="left", padx=(8, 0))
        Tooltip(self._diag_send_now,
                "Uploads every waiting error report right now, whatever the "
                "setting above says. Runs in the background, so a slow "
                "network cannot freeze the window.")
        add_row("Send reports", _send_row, 14)
        # FIRST PAINT: the widgets above are created with placeholder text
        # ("…", empty), so without this the row shipped blank until the user
        # toggled something. It must run AFTER add_row, since the handles
        # are what it re-renders.
        self._diag_refresh_row()

        tk.Label(setf, text="Excluded domains", bg=PANEL, fg=ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w",
                                                     pady=(8, 0))
        row = tk.Frame(setf, bg=PANEL)
        # NO PIXEL WRAPPING: the hard-coded line breaks were tuned for a
        # wide window. In a narrow pane the text CLIPPED at the button
        # ("skip HookI") and at the smallest supported width the clip
        # landed on "HookIP", reading as "Skip HookIP" - the two labelled
        # controls visibly touching each other. 
        _excl_hint = tk.Label(
            row, text="One per line; wildcards like *.example.com work. "
                      "These sites skip HookIP completely \u2014 useful for "
                      "banking apps or anything that dislikes modified "
                      "handshakes.",
            bg=PANEL, fg=MUTED, justify="left", anchor="w")
        _excl_hint.pack(side="left", fill="x", expand=True,
                        padx=(0, 10))
        self._excl_hint = _excl_hint
        # WRAP TO THE SPACE THAT IS ACTUALLY LEFT, not to a guessed
        # constant: the label box tracks the pane, anything wider is
        # clipped (the "skip HookI" crossover into the button) and
        # anything narrower wastes the row. The wrap follows the label
        # width, so the text grows downward instead of running under
        # the button.
        def _wrap_excl_hint(_e=None):
            try:
                avail = max(120, _excl_hint.winfo_width())
                if int(str(_excl_hint.cget("wraplength")) or 0) != avail:
                    _excl_hint.configure(wraplength=avail)
            except (tk.TclError, AttributeError, ValueError):
                pass
        _excl_hint.bind("<Configure>", _wrap_excl_hint, add="+")
        try:
            self.root.after_idle(_wrap_excl_hint)
        except (tk.TclError, RuntimeError):
            pass
        rb = tk.Button(row, text="Reset defaults", command=self._reset_excluded,
                       bg="#202634", fg=FG, bd=0, padx=8, pady=2,
                       activebackground="#2a3244", activeforeground=FG,
                       cursor="hand2")
        rb.pack(side="right")
        self.set_widgets.append(rb)   # disabled while the proxy runs
        Tooltip(rb, "Put the excluded list back to the default entries.",
                disabled_text=
                    "Locked while the proxy runs — press ⏹ Stop first "
                    "(a reset applies on the next Start anyway).")
        row.pack(fill="x", pady=(6, 2))
        exclwrap = tk.Frame(setf, bg=PANEL)
        exclwrap.pack(fill="x")
        self.excl_count = tk.Label(setf, text="", bg=PANEL, fg=MUTED,
                                   font=("Segoe UI", 8), anchor="w",
                                   justify="left",
                                   wraplength=self._DIAG_WRAPLENGTH)
        self.excl_count.pack(fill="x", pady=(2, 0))
        Tooltip(self.excl_count,
                "Live count of parsed exclusion patterns (comments and "
                "blank lines excluded). * and ? are wildcards; a bare "
                "domain also covers its subdomains.")
        self.excl_text = tk.Text(exclwrap, bg="#0d1017", fg=FG, insertbackground=FG,
                          selectbackground=faq.SEL_BG, selectforeground=SELECT_FG,
                          # the same highlight when this pane is not focused
                          # (Tk repaints an unfocused selection otherwise)
                          inactiveselectbackground=faq.SEL_BG,
                                 font=("Consolas", 9), height=3)
        self.excl_text.insert("1.0", "\n".join(self.cfg.excluded))
        # NO PRIVATE WHEEL RULE HERE: this bar had its own ONE-LINE
        # handler bolted on top of the shared one, so its arrows were the
        # only ones that scrolled a single line while every other bar
        # moved three - and the press was swallowed before the arrow
        # check could see it. The shared bar handles wheel + arrows.
        sb_excl = self._vscrollbar(exclwrap, self.excl_text)
        sb_excl.pack(side="right", fill="y")
        self.excl_text.pack(side="left", fill="both", expand=True)
        self.set_widgets.append(self.excl_text)
        self.excl_text.bind("<KeyRelease>",
                            lambda _e: self._update_excl_count(), add="+")
        self._update_excl_count()
        Tooltip(self.excl_text,
                "Domains that skip HookIP completely, in every proxy mode:\n"
                "they are added to the Windows bypass list (manual) or served\n"
                "as DIRECT (PAC/both). One per line; wildcards like\n"
                "*.example.com are allowed; lines starting with # are ignored.\n"
                "Handy for banking apps, games with anti-cheat, or captive\n"
                "portals that dislike modified handshakes.",
                disabled_text=
                    "Locked while the proxy runs — exclusions here apply "
                    "on the next Start. To exclude a site RIGHT NOW, "
                    "right-click its line in the Activity log and pick "
                    "'Exclude this site'.")
        sf_row = tk.Frame(setf, bg=PANEL)
        sf_row.pack(anchor="w", pady=(5, 0))
        sf_set = tk.Label(sf_row, text=f"Data folder: {_APP_DIR}",
                          bg=PANEL, fg=MUTED)
        sf_set.pack(side="left")
        Tooltip(sf_set,
                "The folder HookIP installs its data into "
                "(%LOCALAPPDATA%\\HookIP): settings, encrypted logs, the "
                "recovery copy and the keystore. Open it to inspect or "
                "back up your data.")
        open_data = tk.Button(
            sf_row, text="Open data folder", command=self._open_data_folder,
            bg="#202634", fg=FG, bd=0, padx=8, pady=1,
            activebackground="#2a3244", activeforeground=FG,
            cursor="hand2", font=("Segoe UI", 8))
        open_data.pack(side="left", padx=(8, 0))
        Tooltip(open_data,
                "Open %LOCALAPPDATA%\\HookIP in Explorer — settings, "
                "encrypted session logs, the recovery copy and the keystore "
                "live there. This is a normal per-user folder; no admin is "
                "needed to read it.")
        # BORN LOCKED: the Settings tab can be FIRST-built while the
        # proxy already runs (Start force-builds it via
        # _ensure_settings_built; tray Start, autostart). _set_running_ui
        # only runs on a state CHANGE — without this the widgets would
        # come up editable while the proxy is live (a port switch
        # mid-session would race the apply).
        if self.running or getattr(self, "_starting", False):
            for w in self.set_widgets:
                _set_state(w, "disabled")
        # WHEEL OVER THE FORM, not just over its empty background: Tk
        # wheel events go to the widget under the pointer and do not
        # bubble, so the Settings pane only scrolled when the pointer
        # was on a bare inner frame. Bind every non-input descendant
        # (inputs keep their own wheel behavior: a combobox wheel must
        # not scroll the pane under the user's selection).
        # the exclusions box and its scrollbar scroll THEMSELVES; the pane
        # wheel must not be added on top of them (see _bind_wheel_skip_own)
        try:
            _excl_skip = {str(exclwrap), str(self.excl_text), str(sb_excl)}
        except (NameError, tk.TclError):
            _excl_skip = set()
        def _bind_wheel_skip_own(w):
            """Bind the pane wheel, but never over a widget that scrolls
            itself (the exclusions box and its scrollbar).

            A SCROLLABLE PANE OWNS ITS WHEEL: the walk used to bind the
            pane wheel to the exclusions Text and its scrollbar anyway, so
            ONE notch scrolled BOTH the box and the Settings page - the
            "the two scrollbars touch each other" report. A combobox or an
            entry keeps its own wheel behavior too (a notch over a
            dropdown must not move the form under the user's selection).
            """
            if isinstance(w, (ttk.Entry, ttk.Combobox, tk.Entry)):
                # AN INPUT IS NOT A SCROLLER: Tk turns a notch over a
                # combobox through its VALUES and over an entry through
                # its text, neither scrolls a page. Unbound, they were
                # the holes the wheel fell through, so the form only
                # scrolled when the pointer happened to be on a label.
                # Claimed, not returned: one gesture stays one step.
                App._bind_input_wheel(w, canvas)
            elif not isinstance(w, (tk.Text, tk.Scrollbar, ttk.Scrollbar)):
                App._bind_auto_scroll(w, canvas)
            for child in w.winfo_children():
                if str(child) in _excl_skip:
                    continue
                _bind_wheel_skip_own(child)
        _bind_wheel_skip_own(inner)
        # the pane itself: a notch over the canvas (the fitted form covers
        # it) drives the page, and the form has no xview of its own to and
        # fro - a sideways swipe still lands here, not on the window
        App._bind_auto_scroll(canvas, canvas)
        # a fresh build must open at the TOP, not at whatever offset
        # the previous content left the shared canvas at
        try:
            self._setf_canvas = canvas
            canvas.yview_moveto(0.0)
        except (tk.TclError, AttributeError):
            pass

    def _build_diag_tab(self):
        """Diagnostics tab contents (lazy: built on first open or when
        run_diagnostics needs the tree)."""
        diagf = self._diagf_holder
        for w in diagf.winfo_children():
            w.destroy()
        # Two compact toolbar rows: checks first, housekeeping/report second.
        # One long row overflowed at the 820 px default.
        btns = tk.Frame(diagf, bg=PANEL)
        btns.pack(fill="x")
        btns2 = tk.Frame(diagf, bg=PANEL)
        btns2.pack(fill="x", pady=(4, 0))
        self._diag_buttons = []
        tips = {
            "Run full check": "Runs every diagnostic: settings sanity, system state,\n"
                              "antivirus, DNS resolvers and a real end-to-end\n"
                              "tunnel test (start the proxy for the tunnel part).",
            "DNS only": "Tests each DNS-over-HTTPS resolver with a real lookup.",
            "Tunnel only": "Opens a real HTTPS connection through HookIP to two\n"
                           "well-known sites (needs the proxy to be running).",
            "System only": "Shows Windows/antivirus/proxy state and flags a stale\n"
                           "proxy left behind by a crash.",
        }
        for text, cmd in (("Run full check", lambda: self.run_diagnostics("all")),
                          ("DNS only", lambda: self.run_diagnostics("dns")),
                          ("Tunnel only", lambda: self.run_diagnostics("tunnel")),
                          ("System only", lambda: self.run_diagnostics("system"))):
            primary = text == "Run full check"
            b = tk.Button(btns, text=text, command=cmd,
                          bg=BTN_OK if primary else "#202634",
                          fg="white" if primary else FG, bd=0,
                          padx=10, pady=4,
                          activebackground=BTN_OK_HI if primary else "#2a3244",
                          activeforeground="white" if primary else FG,
                          cursor="hand2")
            b.pack(side="left", padx=(0, 6))
            Tooltip(b, tips.get(text, text))
            self._diag_buttons.append(b)
        cc_btn = tk.Button(btns2, text="Clear DNS cache", command=self._clear_cache,
                           bg="#202634", fg=FG, bd=0, padx=8, pady=3,
                           activebackground="#2a3244", activeforeground=FG,
                           cursor="hand2")
        cc_btn.pack(side="left")
        Tooltip(cc_btn,
                "DNS answers are cached in RAM inside the running proxy —\n"
                "nothing is written to disk. The cache refills automatically\n"
                "as you browse. Clearing drops every saved answer, so the\n"
                "next connections do brand-new DoH lookups (use after a\n"
                "network change, or if a site moved to a new server).")
        cr_btn = tk.Button(btns2, text="Copy report", command=self._copy_diag_report,
                           bg="#202634", fg=FG, bd=0, padx=8, pady=3,
                           activebackground="#2a3244", activeforeground=FG,
                           cursor="hand2")
        cr_btn.pack(side="right")
        Tooltip(cr_btn,
                "Copy everything above to the clipboard — perfect for "
                "attaching to a bug report.")
        bdr_btn = tk.Button(btns2, text="Build report bundle",
                               command=self._diag_build_report,
                               bg="#202634", fg=FG, bd=0, padx=8, pady=3,
                               activebackground="#2a3244", activeforeground=FG,
                               cursor="hand2")
        bdr_btn.pack(side="left", padx=(6, 0))
        Tooltip(bdr_btn,
                "Builds a local ZIP with INFO+ lines only — DEBUG, usernames,"
                " computer names, proxy credentials and e-mails are redacted"
                " before writing. Hostnames are kept because they are the"
                " diagnostic value. Nothing is uploaded.")
        cols = ("check", "result", "details")
        self.diag_tree = ttk.Treeview(diagf, columns=cols, show="headings",
                                      height=11)
        # A CHECK MUST FIT ITS OWN COLUMN: at 210 px the longest row names
        # ("Hosts file (C:\Windows\...)") were clipped to "Hosts file (C:\W…"
        # while their Result read "admin-own…" - the two parts of ONE
        # sentence were cut off at both separators. These widths are the
        # MEASURED needs of the rows (#TEMP%\probe_cols.py on Segoe UI 9),
        # and a narrower window may not shrink them (see _fit_diag_cols):
        # Details stretches, the other two never give way.
        # Details ~230 keeps its position (tree left edge ≈ 11 px +
        # check 298 + result ~152 + details 230 ≈ 700): every value that
        # matters starts where the table's vertical rules are, and the
        # row tooltip carries the rest.
        self._diag_col_need = {"check": 298, "result": 152, "details": 230}
        for cid, text in (("check", "Check"), ("result", "Result"),
                          ("details", "Details")):
            self.diag_tree.heading(cid, text=text)
            self.diag_tree.column(cid, width=self._diag_col_need[cid],
                                  minwidth=self._diag_col_need[cid],
                                  anchor="w", stretch=(cid == "details"))
        self.diag_tree.tag_configure("section", font=("Segoe UI Semibold", 9),
                                     background="#1b2130")
        self.diag_tree.tag_configure("ok", foreground=OK)
        self.diag_tree.tag_configure("fail", foreground=ERR)
        self.diag_tree.tag_configure("warn", foreground=WARN)
        self.diag_tree.tag_configure("info", foreground=MUTED)
        diag_sb_y = self._vscrollbar(diagf, self.diag_tree)
        diag_sb_y.pack(side="right", fill="y", pady=(8, 0))
        # a SIDEWAYS bar appears only when the window is too narrow for the
        # three measured columns; it is created packed AFTER the tree so a
        # too-narrow window never shows a dead bar, and _fit_diag_columns
        # re-packs it into place when the tree cannot hold every column
        self.diag_tree.pack(fill="both", expand=True, pady=(8, 0))
        self._diag_sb_x = self._hscrollbar(diagf, self.diag_tree)
        # A NARROW WINDOW MUST NOT SILENTLY CLIP THE CHECK COLUMN: when the
        # three columns cannot all have their measured width, the table may
        # scroll SIDEWAYS (the pane wheel already answers Shift/Alt) instead
        # of cutting the row names at the separators. The decision is made
        # from the live tree width on every resize, never from a constant.
        self._diag_fit_after = None

        def _fit_diag(_e=None):
            try:
                if self._diag_fit_after is not None:
                    self.root.after_cancel(self._diag_fit_after)
                self._diag_fit_after = self.root.after(
                    80, lambda: App._fit_diag_cols(self))
            except (tk.TclError, RuntimeError):
                pass

        try:
            self.diag_tree.bind("<Configure>", _fit_diag, add="+")
        except tk.TclError:
            pass
        _fit_diag()
        # Details stretches; long values stay available in the row tooltip.
        # Removing the always-visible horizontal bar saves height and avoids
        # the old clipped Check/Result columns at the default width.
        # Empty state: a brand-new Diagnostics tab was a large blank
        # Treeview with no hint that the buttons above are the starting
        # point. The first run clears this row immediately.
        try:
            self.diag_tree.insert(
                "", "end",
                values=("No checks run yet", "—",
                        "Click Run full check, DNS only, Tunnel only or "
                        "System only above."),
                tags=("info",))
        except tk.TclError:
            pass
        # diagnostics scroll-activity stamp: the results pump must not
        # insert rows mid-gesture (a Treeview re-layout on every insert is
        # what made dragging THIS scrollbar feel sticky too). Same grace
        # as the Activity log.
        self._diag_scroll_at = 0.0
        self._diag_pending = []

        def _diag_stamp(_e=None):
            self._diag_scroll_at = time.monotonic()

        # ONE GESTURE, BOTH AXES: the wheel anywhere over Diagnostics (the
        # two button rows, the tree, the gap under it) scrolls the
        # results; Shift/Alt goes sideways (the Details column is wider
        # than the window); Ctrl is fast. The stamp on every notch keeps
        # the pump from inserting rows mid-gesture.
        self._bind_pane_wheel(diagf, self.diag_tree)
        # the TREE needs the stamp as well (its wheel scrolls itself)
        for _w in (self.diag_tree,):
            try:
                _w.bind("<MouseWheel>", _diag_stamp, add="+")
                _w.bind("<Button-4>", _diag_stamp, add="+")
                _w.bind("<Button-5>", _diag_stamp, add="+")
            except (tk.TclError, AttributeError):
                pass

        def _diag_sb_y_cmd(*a):
            _diag_stamp()
            self.diag_tree.yview(*a)

        diag_sb_y.configure(command=_diag_sb_y_cmd)

        def _diag_row_text(iid):
            """Row tip: the full detail line — the Details column clips at
            420 px while DNS answers or error text run much longer."""
            try:
                vals = self.diag_tree.item(iid, "values")
            except (tk.TclError, RuntimeError):
                return ""
            if not vals or len(vals) < 3:
                # section rows carry values=(title, '', '') — no tip
                return ""
            check, result, details = (str(v) for v in vals[:3])
            if not check:
                return ""
            return f"{check} — {result}\n{details}"

        TreeviewTips(
            self.diag_tree, _diag_row_text,
            default_text="Diagnostic results: green = pass, amber = needs "
                         "attention, red = failed. Rows appear as each "
                         "check finishes — hover a row for the full, "
                         "unclipped detail.")
        self._diag_queue = []
        self._diag_lock = threading.Lock()
        self._diag_results = []          # (section, check, result, details) for report
        self._diag_running = False

    def _late_build_log_tab(self):
        """Build the Activity-log tab after the first paint (400 ms after
        launch). Marked built ONLY on success — a failed build stays
        unbuilt, logs the reason, and the next tab click retries it
        (the pump keeps buffering entries meanwhile; nothing is lost)."""
        if "logf" in self._built_tabs:
            return
        try:
            self._build_log_tab()
        except Exception as exc:   # noqa: BLE001 — visible + retryable
            try:
                self.log.error(
                    f"Could not build the Activity log — open the tab "
                    f"to retry ({type(exc).__name__}: {exc}).")
            except Exception:
                pass
            self._tab_build_error("logf", "Activity log", exc)
            return
        self._built_tabs.add("logf")

    def _tab_build_error(self, key, label, exc):
        """A failed lazy build must NEVER leave a blank tab. Replace the
        holder contents with a readable error and a Retry button; the
        next tab click also retries automatically (the key stays out of
        _built_tabs)."""
        holder = getattr(self, "_" + key + "_holder", None)
        if holder is None:
            return
        try:
            for w in holder.winfo_children():
                w.destroy()
            box = tk.Frame(holder, bg=PANEL)
            box.pack(fill="both", expand=True)
            tk.Label(box, text=f"{label} could not be opened",
                     bg=PANEL, fg=WARN,
                     font=("Segoe UI Semibold", 11)).pack(pady=(48, 6))
            tk.Label(box, text=f"{type(exc).__name__}: {str(exc)[:220]}",
                     bg=PANEL, fg=MUTED, wraplength=520,
                     justify="center").pack(padx=24)
            _retry = tk.Button(box, text="Retry", command=lambda: self._retry_tab(
                      key, label), bg="#202634", fg=FG, bd=0,
                      padx=16, pady=5, activebackground="#2a3244",
                      activeforeground=FG, cursor="hand2")
            _retry.pack(pady=14)
            Tooltip(_retry,
                    f"Build the {label} tab again - a lazy tab that failed "
                    "to build (a missing file, a transient error, low "
                    "memory) is rebuilt in place; the rest of HookIP keeps "
                    "working either way.")
        except (tk.TclError, RuntimeError):
            pass

    def _retry_tab(self, key, label):
        builder = self._tab_builders.get(key)
        if builder is None:
            return
        try:
            builder()
        except Exception as exc:   # noqa: BLE001 — show it again
            self._tab_build_error(key, label, exc)
            return
        self._built_tabs.add(key)
    def _late_build_settings_tab(self):
        """Prefetch Settings after launch so the first click is instant.

        Runs on EITHER state: the old `or self.running` skip meant a user
        who pressed Start early saw an EMPTY Settings pane on the first
        click, because the only thing that could build it was a prefetch
        that had already been skipped. Building it during the run is the
        same locked form the build-time path applies.
        """
        if "setf" in self._built_tabs:
            return
        holder = getattr(self, "_setf_holder", None)
        builder = self._tab_builders.get("setf")
        if builder is None or holder is None:
            return
        try:
            builder()
        except Exception as exc:  # noqa: BLE001 — click retry remains
            # REMEMBER WHY: a blank Settings tab in the field report had no
            # trace at all - the prefetch swallowed the reason. Kept on the
            # instance so _tab_build_error and diagnostics can show it.
            self._tab_build_last = {"key": "setf",
                                    "error": f"{type(exc).__name__}: {exc}",
                                    "when": time.strftime("%H:%M:%S")}
            try:
                self.log.error(
                    f"Settings prefetch failed — the tab will retry when "
                    f"opened ({type(exc).__name__}: {exc}).")
            except Exception:
                pass
            return
        self._built_tabs.add("setf")
        if not self._setf_holder.winfo_children():
            # an EMPTY holder after a "successful" build is the blank-tab
            # bug: verify, and fall back to the visible error + retry
            self._built_tabs.discard("setf")
            self._tab_build_error("setf", "Settings",
                                  RuntimeError("the form was not created"))

    def _late_build_diag_tab(self):
        """Prefetch Diagnostics so its first click does not build the
        Treeview on the interaction path."""
        if "diagf" in self._built_tabs or self.running:
            return
        holder = getattr(self, "_diagf_holder", None)
        builder = self._tab_builders.get("diagf")
        if builder is None or holder is None:
            return
        try:
            builder()
        except Exception as exc:  # noqa: BLE001 — click retry remains
            try:
                self.log.error(f"Diagnostics prefetch failed — the tab "
                               f"will retry when opened "
                               f"({type(exc).__name__}: {exc}).")
            except Exception:
                pass
            return
        self._built_tabs.add("diagf")

    def _on_tab_changed(self, _event=None):
        """Lazy tab builder: the first select of Log/Settings/Diagnostics
        constructs that tab's content inside its holder frame. Later
        switches are no-ops."""
        _tab_t0 = time.perf_counter()
        try:
            self._on_tab_changed_inner(_event)
        finally:
            self._perf_slow("Tab switch/build",
                            (time.perf_counter() - _tab_t0) * 1000.0, 100.0)

    def _on_tab_changed_inner(self, _event=None):
        try:
            tab = self.nb.select()
            txt = str(self.nb.tab(tab, "text")).strip()
            self._tab_switch_until = time.monotonic() + 0.20
        except (tk.TclError, RuntimeError):
            return
        if tab == getattr(self, "_dash_tab", None):
            # Refresh immediately when returning to Dashboard; its widgets
            # were intentionally left alone while another tab was visible.
            self._last_spark_t = 0.0
            self._dash_schedule(40)
            return
        key = {"Activity": "logf", "Settings": "setf",
               "Diagnostics": "diagf",
               "FAQ": "faqf"}.get(txt.split()[0] if txt else "")
        if key is None:
            return
        if key == "setf":
            # a resize that happened WHILE this tab was hidden can leave the
            # canvas at its old width; re-fit once the tab geometry settles.
            try:
                self.root.after(80, self._refit_settings)
            except (tk.TclError, RuntimeError):
                pass
        if key == "diagf":
            # Wake the deferred diagnostics pump after the tab-switch
            # grace; queued rows render as one batch.
            try:
                _schedule_diag(self, 250)
            except (tk.TclError, RuntimeError):
                pass
        holder = getattr(self, "_" + key + "_holder", None)
        builder = self._tab_builders.get(key)
        if builder and key not in self._built_tabs and holder is not None:
            # BUILD FIRST, mark built only on success: the old order
            # (add to _built_tabs, then build) meant an exception in a
            # builder left the tab marked built but EMPTY — permanently:
            # no retry on the next click, and the pump kept skipping.
            try:
                builder()
            except Exception as exc:   # noqa: BLE001 — a failed build must
                # be visible and RETRYABLE, not an empty silent tab
                self._built_tabs.discard(key)
                try:
                    self.log.error(
                        f"Could not build the {txt.strip()} tab — click "
                        f"the tab again to retry ({type(exc).__name__}: "
                        f"{exc}).")
                except Exception:
                    pass
                self._tab_build_error(key, txt.strip(), exc)
                return
            if holder is not None and not holder.winfo_children():
                # the builder returned but created NOTHING: treat it as a
                # failure (visible Retry) instead of a permanently blank tab
                self._built_tabs.discard(key)
                self._tab_build_error(key, txt.strip(),
                                      RuntimeError("the tab was not built"))
                return
            self._built_tabs.add(key)
            if key == "logf":
                try:
                    self._schedule_log_pump(10)
                except (tk.TclError, RuntimeError):
                    pass
            # PRE-DRAW ON SHOW: a tab that was hidden while data arrived
            # shows current rows immediately instead of waiting for the
            # next cadence tick (the dirty flags were set by those skips).
            if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
                self._wake_pre_apply()
        elif key == "logf":
            # SHOWING AN ALREADY-BUILT LOG MUST PUMP NOW. The pump above
            # only ran on the FIRST build, so every later visit waited for
            # the idle cadence (up to 1.5 s) before the first line appeared:
            # the user opened the Activity log while the proxy ran and saw
            # an EMPTY pane and a blank count for a moment, exactly the
            # "shows empty everything" report. Entries buffered while the
            # tab was hidden are queued, so one immediate pass paints them.
            try:
                self._schedule_log_pump(0)
            except (tk.TclError, RuntimeError):
                pass
            if getattr(self, "_log_dirty", False):
                self._wake_pre_apply()

    # -- diagnostics helpers -------------------------------------------------
    def _diag_section(self, title):
        with self._diag_lock:
            if len(self._diag_queue) < 2000:
                self._diag_queue.append(("section", title, "", ""))

    def _diag_result(self, check, result, details="", tag="info"):
        with self._diag_lock:
            if len(self._diag_queue) < 2000:
                self._diag_queue.append(("result", check, result, details, tag))

    def _schedule_diag_pump(self, delay):
        aid = getattr(self, "_diag_pump_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError, RuntimeError):
                pass
        try:
            self._diag_pump_after = self.root.after(
                delay, self._pump_diag)
        except (tk.TclError, RuntimeError):
            self._diag_pump_after = None

    def _pump_diag(self):
        self._diag_pump_after = None
        _pump_t0 = time.perf_counter()
        try:
            # RESIZE/MOVE/TAB-SWITCH DEFERRAL: diagnostics inserts are a
            # full Treeview layout each. Inserting rows while the user is
            # dragging/resizing the window was the remaining massive-lag
            # path, especially during a full check on a running proxy.
            # Also do not render a hidden Diagnostics tab at all: keep the
            # rows queued (bounded) until the tab is opened.
            _now = time.monotonic()
            _busy = (_now < getattr(self, "_resize_until", 0.0)
                     or _now < getattr(self, "_move_until", 0.0)
                     or _now < getattr(self, "_tab_switch_until", 0.0))
            try:
                _visible = (self.nb.select()
                            == getattr(self, "_diag_tab", ""))
            except (tk.TclError, AttributeError, RuntimeError):
                _visible = True
            if _busy or not _visible:
                _schedule_diag(self, 300 if _busy else 800)
                return
            with self._diag_lock:
                msgs = list(self._diag_queue)
                self._diag_queue.clear()
            # SCROLL-FIRST: do not insert rows while the diagnostics
            # scrollbar/wheel is in use — every Treeview insert is a full
            # layout pass and made the drag stutter. Rows wait in a
            # bounded pending list; the next tick after the gesture
            # inserts them in one batch.
            scrolling = (time.monotonic()
                         - getattr(self, "_diag_scroll_at", 0.0)) < 1.2
            if scrolling:
                if msgs:
                    pending = getattr(self, "_diag_pending", None)
                    if pending is None:
                        pending = self._diag_pending = []
                    pending.extend(msgs)
                    if len(pending) > 2000:
                        del pending[:-2000]
                _schedule_diag(self, 250)
                return
            pending = getattr(self, "_diag_pending", None)
            if pending:
                msgs = pending + msgs
                self._diag_pending = []
            # RENDER BUDGET: a full check that ran while the tab was hidden
            # can leave hundreds of rows queued. Inserting them all in one
            # tick freezes the window right as the user starts moving or
            # switching tabs. Insert a bounded batch per tick.
            if len(msgs) > 80:
                self._diag_pending = msgs[80:][-2000:]
                msgs = msgs[:80]
            tree = getattr(self, "diag_tree", None) # None until the
            # Diagnostics tab is built (lazy tabs) — results accumulate
            # in _diag_results and render when the tab opens
            last = None
            for m in msgs:
                if m[0] == "section":
                    self._diag_results.append((m[1], "", "", ""))
                    iid = (tree.insert("", "end", values=(m[1], "", ""),
                                       tags=("section",)) if tree else None)
                else:
                    _, check, result, details, tag = m
                    self._diag_results.append(("", check, result, details))
                    iid = (tree.insert("", "end",
                                       values=(check, result, details),
                                       tags=(tag,)) if tree else None)
                if iid:
                    last = iid
            # ONE scroll decision for the whole batch: the old code called
            # tree.yview() (a full layout pass) for EVERY row, so a running
            # report made the diagnostics scrollbar stutter while the user
            # was dragging it.
            if tree is not None and last is not None:
                try:
                    if tree.yview()[1] >= 0.99:
                        tree.see(last) # needs an item id, not "end"
                except tk.TclError:
                    pass
            # IDLE BACK-OFF: with no checks running and an empty queue the
            # old 200 ms loop woke the Tk event loop five times a second
            # forever. Slow it down; run_diagnostics re-arms the fast path.
            delay = (30 if getattr(self, "_diag_pending", None)
                     else 200 if (self._diag_running or msgs) else 800)
            self._perf_slow("Diagnostics render",
                            (time.perf_counter() - _pump_t0) * 1000.0)
            _schedule_diag(self, delay)
        except Exception as exc: # noqa: BLE001 — never stop the diag pump
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            try:
                self.log.error(f"diagnostics pump error: {exc}")
            except Exception:
                pass
            try:
                _schedule_diag(self, 400)
            except (tk.TclError, RuntimeError):
                return

    # LEAN-UI GOVERNOR: frame times above this mean the machine cannot
    # afford the cosmetic layer (per-stat flashes, spark redraws). Two
    # dashboard passes per second that each take 25 ms are 5% of a core
    # spent on decoration - the "HookIP makes my laptop warm/slow" report.
    _LEAN_FRAME_MS = 22.0

    def _note_frame(self, ms):
        """Feed one UI pass duration into the lean-mode governor.

        Cheap (a deque append + a compare). Self-tuning: it only ever
        turns the cosmetic layer OFF, and turns it back on after the pass
        times recover, so a fast machine keeps every animation.
        """
        try:
            if not isinstance(getattr(self, "_frame_ms_hist", None), list):
                self._frame_ms_hist = []
            hist = self._frame_ms_hist
            hist.append(float(ms))
            del hist[:-12]
            if len(hist) < 6:
                return
            srt = sorted(hist)
            med = srt[len(srt) // 2]
            lean_now = bool(getattr(self, "_lean_ui", False))
            if not lean_now and med > App._LEAN_FRAME_MS:
                self._lean_ui = True
                self.log.info(
                    f"UI passes are taking ~{med:.0f} ms on this machine "
                    "(median) - turning OFF the decorative animations "
                    "(number flashes, sparkline refresh) to keep the app "
                    "responsive. Data updates continue at the normal rate.")
            elif lean_now and med < App._LEAN_FRAME_MS * 0.6:
                self._lean_ui = False
                self.log.debug(
                    f"UI passes back to ~{med:.0f} ms - decorative "
                    "animations re-enabled.")
        except Exception:      # noqa: BLE001 - never break a frame
            pass

    def _flash_stat(self, key):
        """A 180 ms white flash when a dashboard number changes -
        the at-a-glance feedback that live traffic is being counted."""
        if getattr(self, "_lean_ui", False):
            return              # decoration is what lean mode drops first
        label = getattr(self, "dash_vars", {}).get(key)
        if label is None:
            return
        pending = getattr(self, "_stat_flash_after", {})
        aid = pending.get(key)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        try:
            label.configure(fg="#ffffff")
            pending[key] = self.root.after(
                180, lambda: self._unflash_stat(key))
        except (tk.TclError, AttributeError):
            pass

    def _unflash_stat(self, key):
        label = getattr(self, "dash_vars", {}).get(key)
        colors = getattr(self, "_dash_colors", {}).get(key)
        if label is None or colors is None:
            return
        lit, normal = colors
        try:
            txt = str(label.cget("text"))
            label.configure(fg=lit if txt not in ("0", "0 B") else normal)
        except tk.TclError:
            pass
        getattr(self, "_stat_flash_after", {}).pop(key, None)

    def _stat_card(self, parent, key, label, initial):
        compact = bool(getattr(self, "_compact_ui", False))
        card = tk.Frame(parent, bg="#1b2130",
                padx=10 if compact else 11,
                pady=6 if compact else 7)
        _idx = len(self.dash_vars)
        card.grid(row=_idx // 3, column=_idx % 3, sticky="nsew",
                  padx=(0, 8) if _idx % 3 < 2 else 0,
                  pady=(0, 8) if _idx < 3 else 0)
        tips = {
            "connections": "Total connections made through HookIP this "
                           "session (counts attempts, good or bad).",
            "active": "Connections open right now — normally a handful.",
            "failed": "Proxy attempts that failed after every strategy — "
                      "not site-level 403/404, iframe refusal, or an "
                      "adblocked player.",
            "blocked": "Hosts refused at DNS level (dead or blocked "
                       "ad/tracker endpoints) — expected and harmless.",
            "up": "Total data sent through the proxy this session.",
            "down": "Total data received through the proxy this session.",
        }
        Tooltip(card, tips.get(key, ""))
        colors = {"failed": (ERR, FG), "active": (OK, FG), "blocked": (WARN, FG)}   # (lit color, normal)
        lit, normal = colors.get(key, (FG, FG))
        val = tk.Label(card, text=str(initial), font=("Segoe UI Semibold", 17 if compact else 18),
                       bg="#1b2130", fg=normal if initial == 0 else lit)
        val.pack()
        caption = tk.Label(card, text=label, bg="#1b2130", fg=MUTED,
                           font=("Segoe UI", 9))
        caption.pack()
        try:
            self._dash_card_surfaces.append(
                (card, (val, caption), "#1b2130"))
        except AttributeError:
            pass
        # keep the colors OFF the widget object: a Label subclass would be
        # one more widget class to carry around, and monkey-patching Tk
        # widget attributes confuses static analysis for no benefit
        self._dash_colors[key] = (lit, normal)
        self.dash_vars[key] = val

    # ------------------------------------------------------------------
    def _recover_stale_proxy(self):
        """Startup recovery after an unexpected crash: if the app died while
        the proxy was active, Windows still routes everything through a
        HookIP port nobody listens on — the user 'can't connect'. The saved
        backup surviving a clean stop means exactly that happened."""
        try:
            cur = winproxy.read_current()
        except OSError:
            return
        # the RESTORE WRITES are failure-prone (a registry write denied by
        # policy raises OSError out of _write) — they used to run bare and
        # an OSError here KILLED APP STARTUP entirely; every restore call
        # below is guarded and reports honestly instead
        try:
            self._recover_stale_proxy_go(cur)
        except OSError as exc:
            self.log.error(f"Crash recovery failed: {exc} — use the 'Restore "
                           "internet' button after HookIP opens.")

    def _recover_stale_proxy_go(self, cur):
        # STALE-SESSION recognition: after a crash with 'Remember settings'
        # off, THIS session's port/token differ from the crashed one — an
        # exact _is_ours(cur, port, token) missed the stale entry and the
        # caller then discarded the only backup. is_stale_hookip matches
        # EITHER the current session or the session that wrote the backup.
        #
        # A DEAD LOOPBACK ENTRY COUNTS TOO. is_stale_hookip needs the
        # backup's port/token to prove "ours", and after an END TASK those
        # are exactly what is gone: Task Manager's End task can kill the
        # watchdog before it rewrites the backup, the DPAPI key can be
        # unreadable at that moment, and a crash can leave no backup at
        # all. The gate then said "not ours" and THIS function — the only
        # automatic recovery at startup — did nothing, so Windows kept
        # routing every app through a HookIP port with no listener and the
        # user had "no internet" until they found the Restore button. The
        # manual button has recognised that state for a while
        # (is_dead_hookip_entry); startup recovery did not.
        stale = winproxy.is_stale_hookip(cur, self.cfg.port, self.pac_token)
        dead = False if stale else winproxy.is_dead_hookip_entry(cur)
        if self.running or not (stale or dead):
            return
        if winproxy.has_backup():
            # backup exists only when the last activation never stopped
            # cleanly (clean stop deletes it) — restore the original settings
            restored = winproxy.restore_from_file()
            if not restored and winproxy.has_backup():
                # encrypted backup unreadable this session (degraded key):
                # the plaintext recovery script is the second chance
                restored = winproxy.restore_from_cmd()
                if restored:
                    self.log.ok("Recovered from a crash via the recovery "
                                "script (the encrypted backup could not be "
                                "decrypted this session).")
            if restored:
                winproxy.clear_runonce()   # stale crash-cleanup entry
                self.log.ok("Recovered from a crash: system proxy restored to "
                            "your previous settings — internet should work again.")
                notify.notify("HookIP — internet restored",
                              "The app crashed earlier and Windows was still "
                              "pointed at it. Your original connection is back.",
                              timeout_s=12, expiration_min=15)
                return
        if dead and not winproxy.has_backup():
            # an End task can leave the registry on a dead port with NO
            # backup and no recovery script: nothing to decode, but a
            # listener-less loopback proxy is never a working
            # configuration, so leave the user with a direct connection
            # instead of a dead one (same rescue the Restore button does).
            try:
                winproxy.remove_proxy()
                winproxy.clear_runonce()
                self.log.warn(
                    "Recovered from a crash: Windows was still pointed at a "
                    "HookIP session that is no longer running and no saved "
                    "settings were left, so HookIP set a DIRECT connection. "
                    "If you had a corporate proxy, set it in Windows again.")
                notify.notify("HookIP — internet restored",
                              "Windows points at a working connection again.",
                              timeout_s=12, expiration_min=15)
            except OSError as exc:
                self.log.error("Could not clear the dead HookIP proxy "
                               f"({exc}) — set your proxy settings manually.")
            return
        # no (usable) backup, but the registry still points at a dead
        # HookIP-style entry — our own port, the SELF-IDENTIFYING PAC URL of
        # a crashed older session, or any loopback proxy with no listener
        # (`dead` above: what an End task leaves when the backup and its
        # metadata are both gone). BEFORE wiping to direct: the plaintext
        # recovery script may have survived the crash even though the
        # encrypted backup did not — it holds the user's REAL originals
        # (restore-to-direct would throw them away).
        port_s = f"127.0.0.1:{self.cfg.port}"
        if dead or port_s in str(cur.get("ProxyServer") or "") or \
                port_s in str(cur.get("AutoConfigURL") or "") or \
                winproxy.looks_like_ours(cur):
            try:
                if winproxy.restore_from_cmd():
                    winproxy.clear_runonce()
                    self.log.ok("Recovered from a crash via the recovery "
                                "script — your previous settings are back "
                                "(a restart of HookIP usually fixes the key "
                                "problem; if your upstream proxy needed a "
                                "password, enter it again).")
                    return
            except OSError:
                pass
            winproxy.remove_proxy()
            winproxy.clear_runonce()
            self.log.ok("Recovered from a crash: stale HookIP proxy settings "
                        "cleared — internet set to direct connection.")

    def _manual_restore(self):
        """'Restore internet' button: fix a system proxy left pointing at a
        dead HookIP port (crash, watchdog failure, power loss)."""
        if self.running or getattr(self, "_starting", False):
            # STARTING counts too: the proxy may already own the system
            # settings mid-sequence. Pressing Restore there used to race
            # phase 2 (restore, then phase 2 re-applies) — stop it instead.
            self.stop_proxy()   # stopping already restores from backup (+ toast)
            # stop_proxy logs the SPECIFIC outcome (backup restore vs
            # direct-fallback) — a generic 'internet restored' here would
            # be a false success when it actually fell back to direct
            return
        try:
            cur = winproxy.read_current()
        except OSError as exc:
            self.log.error(f"Cannot read proxy settings: {exc}")
            return
        try:
            if winproxy.has_backup():
                if winproxy.is_stale_hookip(cur, self.cfg.port, self.pac_token):
                    # the system still points at HOOKIP — this session's or
                    # the crashed one's port/token (the crashed session's
                    # entries used to be missed here, and the stale backup
                    # — the only one — was then discarded below): the
                    # backup is the real fix
                    restored = winproxy.restore_from_file()
                    if not restored and winproxy.has_backup():
                        # unreadable ENCRYPTED backup (degraded key
                        # session): the plaintext recovery script written
                        # next to it holds the same original values
                        restored = winproxy.restore_from_cmd()
                        if restored:
                            self.log.ok("Restored from the recovery script — "
                                        "the encrypted backup could not be "
                                        "decrypted this session. If your "
                                        "upstream proxy needed a password, "
                                        "enter it again.")
                    if restored:
                        # also drop the crash-cleanup RunOnce entry: after
                        # a manual restore it used to survive and re-apply
                        # the crash-era settings at the NEXT REBOOT
                        winproxy.clear_runonce()
                        self.log.ok("Internet restored: system proxy set back "
                                    "to your previous settings.")
                        notify.notify("HookIP — internet restored",
                                      "Windows points at your original "
                                      "connection again.", expiration_min=15)
                    else:
                        self.log.error(
                            "Restore failed — neither the encrypted backup "
                            "nor the recovery script could be applied "
                            f"({winproxy.RESTORE_CMD}). "
                            "A restart of HookIP usually fixes the key "
                            "problem; try again after restarting.")
                elif winproxy.is_dead_hookip_entry(cur):
                    # DEAD-ENTRY RESCUE: the registry points at a LOOPBACK
                    # proxy with NO LISTENER, but it cannot be proven to be
                    # THIS session's (an End task killed the app before the
                    # plaintext script could be rewritten, the DPAPI key is
                    # degraded, or the crashed session used another port).
                    # This used to fall into "not ours" below, DISCARD the
                    # backup and leave the dead proxy in place for every
                    # restart and shutdown. There is nothing to lose here:
                    # a listener-less loopback proxy is never a working
                    # configuration.
                    restored = winproxy.restore_from_file()
                    if not restored:
                        restored = winproxy.restore_from_cmd()
                    if not restored:
                        try:
                            winproxy.remove_proxy()
                            restored = True
                            self.log.warn(
                                "Restored to a DIRECT connection — the "
                                "previous proxy settings could not be "
                                "decoded this session; re-enter them in "
                                "Windows if you had a corporate proxy.")
                        except OSError:
                            restored = False
                    if restored:
                        winproxy.clear_runonce()
                        self.log.ok("Internet restored: Windows was still "
                                    "pointing at a HookIP session that is no "
                                    "longer running.")
                        notify.notify("HookIP — internet restored",
                                      "Windows points at a working "
                                      "connection again.",
                                      expiration_min=15)
                    else:
                        self.log.error(
                            "Restore failed: Windows still points at a dead "
                            "HookIP port and neither the backup nor the "
                            "recovery script could be applied. Start "
                            "HookIP, press Stop once (that restores it) or "
                            "set your proxy settings manually.")
                else:
                    # FALSE-POSITIVE GUARD: a backup exists but the system
                    # proxy no longer points at HookIP — the user (or
                    # another tool) already fixed it manually. Restoring
                    # the stale backup would CLOBBER their config. Drop
                    # the backup, touch nothing else.
                    winproxy.discard_backup()
                    winproxy.clear_runonce()
                    # the crashed session's CLI env entries can STILL point
                    # at the dead HookIP port even when the system proxy
                    # was fixed by hand — value-matched clear (foreign
                    # values untouched), no-op when nothing is ours
                    try:
                        cleared, detail = winproxy.clear_user_env_proxy(
                            self.cfg.port,
                            excluded=_cli_env_excluded(self.cfg))
                        if cleared:
                            self.log.ok("Stale CLI-tool environment entries "
                                        "cleared too (" + detail + ").")
                        else:
                            self._env_clear_result(cleared, detail,
                                                   "crash recovery")
                    except Exception:
                        pass
                    self.log.ok("Stale proxy backup discarded — the system "
                                "proxy no longer points at HookIP, so there "
                                "is nothing to restore. Your current "
                                "settings were left untouched.")
            elif winproxy._is_ours(cur, self.cfg.port, self.pac_token) or \
                    winproxy.looks_like_ours(cur) or \
                    winproxy.is_dead_hookip_entry(cur):
                # BEFORE wiping to direct: the plaintext recovery script
                # may still hold the user's REAL original settings (the
                # encrypted backup was lost, the script survived) —
                # restore-to-direct would throw them away
                try:
                    if winproxy.restore_from_cmd():
                        winproxy.clear_runonce()
                        self.log.ok("Internet restored from the recovery "
                                    "script — your previous settings are "
                                    "back. If your upstream proxy needed a "
                                    "password, enter it again.")
                        notify.notify("HookIP — internet restored",
                                      "Windows points at your original "
                                      "connection again.", expiration_min=15)
                        return
                except OSError:
                    pass
                winproxy.remove_proxy()
                self.log.ok("Internet restored: HookIP proxy settings cleared "
                            "(direct connection).")
                winproxy.clear_runonce()
                # a crashed session's env entries point at a dead port —
                # the proxy fix alone would still break git/curl/pip until
                # the next HookIP launch
                try:
                    cleared, detail = winproxy.clear_user_env_proxy(
                        self.cfg.port,
                        excluded=_cli_env_excluded(self.cfg))
                    if cleared:
                        self.log.ok("Stale CLI-tool environment entries "
                                    "cleared too (" + detail + ").")
                except Exception:
                    pass
                notify.notify("HookIP — internet restored",
                              "Stale HookIP proxy settings cleared — direct "
                              "connection is back.", expiration_min=15)
            else:
                # nothing proxy-side to fix, but a crashed session may
                # STILL have left CLI env entries pointing at its dead
                # port — the same value-matched clear as the branch above
                try:
                    cleared, detail = winproxy.clear_user_env_proxy(
                        self.cfg.port,
                        excluded=_cli_env_excluded(self.cfg))
                    if cleared:
                        self.log.ok("Stale CLI-tool environment entries "
                                    "cleared (" + detail + ").")
                except Exception:
                    pass
                self.log.info("Nothing to restore — system proxy is already "
                              + winproxy.describe(cur, self.pac_token))
        except OSError as exc:
            self.log.error(f"Restore failed: {exc}")
        # VERIFY what the user actually cares about: the registry can be
        # perfectly restored while the network itself refuses direct
        # access (restricted Wi-Fi/Ethernet). The old message read as a
        # success while apps still failed — probe direct access and say
        # which world the user is in (runs on a worker thread).
        threading.Thread(target=self._post_restore_probe, daemon=True).start()

    def _post_restore_probe(self):
        winproxy.set_thread_description("hookip-restore-probe")
        """Direct-connectivity check after any 'Restore internet' press.

        MULTI-ENDPOINT: one blocked probe site does not mean the network
        has no direct internet. Three independent providers are tried;
        the first clean answer wins. A target that ANSWERS with the wrong
        content (captive portal) is a hard negative; pure transport
        failures are 'unverified', never 'no internet'."""
        targets = (
            ("www.msftconnecttest.com", "/connecttest.txt",
             b"Microsoft Connect Test", (200,)),
            ("detectportal.firefox.com", "/success.txt",
             b"success", (200,)),
            ("www.gstatic.com", "/generate_204", None, (204,)),
        )
        probe_ok = None
        detail = ""
        answered = False
        for host, path, needle, statuses in targets:
            try:
                s = socket.create_connection((host, 80), timeout=4)
                try:
                    req = ("GET " + path + " HTTP/1.1\r\nHost: " + host
                           + "\r\nConnection: close\r\n\r\n")
                    s.sendall(req.encode("ascii"))
                    resp = b""
                    s.settimeout(4)
                    while b"\r\n\r\n" not in resp and len(resp) < 16384:
                        try:
                            part = s.recv(4096)
                        except socket.timeout:
                            break
                        if not part:
                            break
                        resp += part
                finally:
                    try:
                        s.close()
                    except OSError:
                        pass
                head, _, body = resp.partition(b"\r\n\r\n")
                first = head.split(b"\r\n", 1)[0].decode(
                    errors="replace").strip()
                detail = first or "no answer"
                answered = True
                try:
                    status = int(first.split()[1])
                except (IndexError, ValueError):
                    status = 0
                if status in statuses and (needle is None or needle in body):
                    probe_ok = True
                    detail = first
                    break
            except OSError as exc:
                detail = f"{host}: {exc}"
            except Exception as exc: # noqa: BLE001 — a probe must not crash
                detail = f"{type(exc).__name__}: {exc}"
        if probe_ok is None and answered:
            probe_ok = False
        self._ui_queue.put(("restore_probe", (probe_ok, detail)))


    def _apply_restore_probe(self, result):
        """Main thread: report the honest post-restore state — restored
        registry is only half the story; apps also need DIRECT access to
        actually work. Defensive unpack: a malformed payload must never
        kill the UI pump."""
        if isinstance(result, tuple) and len(result) >= 2:
            probe_ok, detail = result[0], result[1]
        else:
            probe_ok, detail = None, ""
        if probe_ok:
            self.log.ok("Direct internet verified — apps reach the network "
                        "without HookIP.")
            return
        if probe_ok is False:
            self.log.warn(
                "Direct internet UNVERIFIED (" + detail + ") — your "
                "Windows proxy settings are at your originals. An "
                "independent probe got an answer but not clean content: "
                "this network or a captive portal may be intercepting "
                "direct traffic right now. HookIP's bypass works only "
                "while HookIP runs — press ▶ Start to route apps "
                "through HookIP again.")
            if bool(getattr(self.cfg, "env_proxy", False)):
                self.log.info(
                    "CLI-tool routing was cleared with the stop (a stale "
                    "HTTP_PROXY must not point at a dead port) — git/curl/"
                    "pip lose their route here until you press Start again.")
            # once per restore-press: actionable, not spam
            notify.notify(
                "HookIP — direct internet unverified",
                "Windows is back on your originals, but a direct probe "
                "got a filter/captive-portal answer. HookIP's bypass "
                "works only while it runs — press Start to use it.",
                timeout_s=15, expiration_min=60)
        else:
            self.log.debug("Post-restore direct probe could not run (" +
                           detail + ").")

    def toggle(self):
        if self.running:
            self.stop_proxy()
        else:
            self.start_proxy()

    def _ensure_settings_built(self):
        """Lazy tabs: the Settings widgets (port_var, frag_var, …) exist
        only after the tab's first build. Start can run BEFORE the user
        ever opens Settings (tray Start, autostart, a hotkey) — reading a
        missing StringVar raised AttributeError and Start silently did
        nothing. Same pattern as run_diagnostics' force-build: build,
        mark only on success (a failed build retries on the next call
        instead of leaving the tab marked-built and empty)."""
        if "setf" not in self._built_tabs:
            try:
                self._build_settings_tab()
            except Exception as exc:      # noqa: BLE001 — visible + retry
                # start_proxy wraps this call, and a half-built tab must
                # NOT be marked built (the next call retries)
                self._tab_build_error("setf", "Settings", exc)
                raise
            self._built_tabs.add("setf")

    def _splash_settle(self, detail=None):
        """Advance the launch splash by one frame (no event pumping).

        `detail` is what the stage just entered is really doing - the line
        under the caption. The generic step text stays when it is None."""
        splash = getattr(self, "_splash", None)
        if splash is None:
            return
        try:
            if detail:
                splash.note(detail)
            splash.settle()
        except Exception:      # noqa: BLE001 - the splash is decoration
            self._splash = None

    # ---- ASCII loading picture (Start) --------------------------------
    # WHAT THE PICTURE SAYS: browser sends the ClientHello, HookIP splits
    # the server name, the DPI filter receives only pieces. The art lives
    # in hookip/asciiart.py (pure text, testable without a display); this
    # is only the timer + the overlay widget. It never delays Start: the
    # proxy comes up underneath it, and the picture leaves once the app is
    # actually running (and has been visible long enough to be read).
    _LOADING_MIN_S = 1.0
    _LOADING_TICK_MS = 90

    def _loading_show(self):
        if getattr(self, "_load_frame", None) is not None:
            return
        try:
            from .asciiart import FRAMES, LAST_PROGRESS_STEP
            from .splash import (animations_enabled, art_text, fit_art_px,
                                 paint_art)
        except Exception:      # noqa: BLE001 - the picture is optional
            return
        try:
            # NO RING HERE: this overlay never takes focus, and a tk
            # widget paints `highlightbackground` only as its FOCUS RING
            # background - so `highlightbackground=ACCENT` was never
            # painted and the overlay read as a stray rectangle. A real
            # 1 px flat frame is what the intent was.
            frm = tk.Frame(self.root, bg=PANEL, bd=1, relief="solid",
                           highlightthickness=0)
            frm.place(in_=self.nb, relx=0, rely=0, relwidth=1,
                      relheight=1)
            # SAME painter and colours as the launch splash: the overlay
            # used to be one grey Label, so the same picture looked flat
            # here and colour-coded on launch.
            # same DPI/resolution rule as the launch splash: pick the
            # pixel size from the room the notebook actually has, so the
            # art is crisp and whole on every screen (it was a fixed 13 pt)
            _aw = self.nb.winfo_width()
            _ah = self.nb.winfo_height()
            if _aw < 120 or _ah < 120:      # not mapped yet
                _aw, _ah = 640, 420
            _px = fit_art_px(max(320, _aw - 40), max(240, _ah - 60))
            txt = art_text(frm, PANEL, FG, ACCENT, MUTED, ok=OK, teal=TEAL,
                           font=("Consolas", -_px))
            txt.pack(expand=True)
            animate = animations_enabled()
            paint_art(txt, 0 if animate else LAST_PROGRESS_STEP)
        except (tk.TclError, RuntimeError, AttributeError):
            return
        self._load_frame = frm
        self._load_text = txt
        self._load_paint = paint_art
        self._load_last = FRAMES - 1
        self._load_progress_last = LAST_PROGRESS_STEP
        self._load_px = _px
        self._load_animate = animate
        self._load_fit = fit_art_px
        self._load_step = 0
        self._load_t0 = time.time()
        self._load_done = False
        self._load_after = None
        # THE STAGE LINE HAS TO START EMPTY. `_loading_tick` and
        # `_loading_settle` paint `_load_detail` under the caption, and
        # `_note_loading` records it - but nothing ever initialised it, so
        # the overlay looked its detail up with a `getattr(..., None)` and
        # the FIRST `_note_loading` call would have set the attribute the
        # paint reads. Declaring it here means the overlay can never read a
        # stage that a previous Start left behind.
        self._load_detail = None
        self._loading_tick()

    def _loading_note(self, detail):
        """Record the stage Start just entered and repaint it NOW.

        The overlay is a picture of what Start is doing, and the caller
        (via `_note_loading`) knows the honest one-line stage: "listener -
        binding 127.0.0.1", "system - belt armed". `_note_loading` looked
        this method up on the App, so it only worked if it existed - and it
        did not, which made every stage note a silent no-op and left the
        overlay's detail line on its generic text for the whole Start."""
        self._load_detail = detail or None
        text = getattr(self, "_load_text", None)
        if text is None:            # no overlay (animations off, or closed)
            return
        try:
            self._load_paint(text, self._load_step, self._load_detail)
            text.update_idletasks()
        except (tk.TclError, RuntimeError, AttributeError, TypeError):
            pass                    # the picture is decoration

    def _loading_tick(self):
        try:
            self._load_after = None
            # TIME-BASED, not tick-counted: the frame slots behind the
            # Settings build and the registry work that Start does, so a
            # counted animation ran past two seconds while the proxy was
            # already up (measured). A slot is chosen from the clock.
            elapsed = time.time() - self._load_t0
            step = int(elapsed / (App._LOADING_TICK_MS / 1000.0))
            # "ready" belongs to the LAST frame only, and the last frame
            # must not appear while Start is still working (a slow disk
            # kept the old overlay announcing "ready" for seconds).
            _last = self._load_last if self._load_done else min(
                self._load_last,
                getattr(self, "_load_progress_last", self._load_last))
            # once Start is DONE, show the completion frame immediately:
            # the clock-based step was still mid-animation when the
            # overlay was removed, so "ready" was never painted at all.
            if not self._load_animate:
                self._load_step = _last
            else:
                self._load_step = (_last if self._load_done
                                   else min(step, _last))
            text = self._load_text
            if text is None:       # cancelled by the tick above/close
                return
            # the user may resize the window during a slow Start: re-fit
            # the art instead of leaving it clipped or tiny
            if self._load_animate:
                _aw = self.nb.winfo_width()
                _ah = self.nb.winfo_height()
                if _aw > 120 and _ah > 120:
                    _px = self._load_fit(max(320, _aw - 40),
                                         max(240, _ah - 60))
                    if _px != self._load_px:
                        self._load_px = _px
                        try:
                            text.configure(font=("Consolas", -_px))
                        except tk.TclError:
                            pass
            self._load_paint(text, self._load_step,
                             getattr(self, "_load_detail", None))
            if self._load_done and elapsed >= App._LOADING_MIN_S:
                self._loading_cancel()
                return
            self._load_after = self.root.after(App._LOADING_TICK_MS,
                                               self._loading_tick)
        except (tk.TclError, RuntimeError, AttributeError):
            self._loading_cancel()
        except Exception:      # noqa: BLE001 - never break the Start path
            self._loading_cancel()

    def _loading_settle(self, detail=None):
        """Repaint the Start overlay at a stage boundary, WITHOUT pumping
        events (the settings build / registry work runs on this thread and
        Tk processes no timers there - the overlay used to sit on 0% for
        the whole build). The frame is chosen from the clock, like the
        launch splash.

        `detail` lets the caller name the stage it is entering; omitted, the
        last recorded stage stays (module-level `_note_loading` records one
        before calling this)."""
        if detail:
            self._load_detail = detail
        text = getattr(self, "_load_text", None)
        if text is None:
            return
        try:
            elapsed = time.time() - self._load_t0
            step = int(elapsed / (App._LOADING_TICK_MS / 1000.0))
            last = getattr(self, "_load_progress_last", self._load_last)
            self._load_step = min(step, last)
            self._load_paint(text, self._load_step,
                             getattr(self, "_load_detail", None))
            text.update_idletasks()
        except Exception:      # noqa: BLE001 - decoration only
            pass

    def _loading_finish(self):
        """Start succeeded: play the last frames out, then remove the art."""
        self._load_done = True

    def _loading_cancel(self):
        """Remove the picture now (Stop/failure/closing)."""
        after_id = getattr(self, "_load_after", None)
        self._load_after = None
        frm = getattr(self, "_load_frame", None)
        self._load_frame = None
        self._load_text = None
        if after_id:
            try:
                self.root.after_cancel(after_id)
            except (tk.TclError, RuntimeError, ValueError):
                pass
        if frm is not None:
            try:
                frm.destroy()
            except (tk.TclError, RuntimeError, AttributeError):
                pass

    def start_proxy(self):
        """Phase 1 (instant): validate the fields and read the UI into
        cfg — then hand the HEAVY startup work to a scheduled callback.
        The old single-method start did everything synchronously, and Tk
        only repaints at idle: the button kept showing '▶ Start' (FROZEN,
        unresponsive-looking) for the whole backup/system-proxy/watchdog
        sequence before snapping to '⏹ Stop'. Now the window repaints the
        'Starting…' state first and the readiness is announced in the log
        with the measured startup time."""
        if self.running or getattr(self, "_starting", False):
            return
        if (getattr(self, "_debug_blocked", False)
                and not antidebug.debug_env_allowed()):
            self.log.error(
                "Start refused: a debugger was detected attached to HookIP. "
                "Close HookIP and restart it without the debugger, or set "
                "HOOKIP_ALLOW_DEBUG=1 for a deliberate debugging run.")
            return
        # PAINT "Starting…" BEFORE ANY WORK: the Settings build (~23 ms of
        # widget creation, and a subprocess spawn when a helper has to run)
        # plus validation used to run inside the click handler, before
        # anything was repainted - the user clicked Start and could not
        # move the window. The latch and the repaint come first; the work
        # continues in _start_validate_and_go, where the loop can breathe.
        self._starting = True
        _watch_sight(self)          # the guard needs a real user
        self._start_aborted = False
        self._start_t0 = time.time()
        self._set_running_ui(False, starting=True)
        # the ASCII picture starts with the CLICK: the first Settings build
        # can take ~1 s, and a loading animation that begins after the work
        # it decorates is not a loading animation
        _show_loading = getattr(self, "_loading_show", None)
        if _show_loading is not None:
            try:
                _show_loading()
            except Exception:      # noqa: BLE001 - the art never blocks Start
                pass
        # A VALIDATION THAT RAISES MUST NOT STAY A PUMPED, PULSING
        # "⏳ Starting…": Tk reports a callback exception through
        # report_callback_exception and keeps looping, so the button used
        # to sit on Starting forever with nothing running.
        def _guarded_validate():
            try:
                self._start_validate_and_go()
            except Exception as exc:   # noqa: BLE001 — never leave the latched
                self._starting = False
                try:
                    self.log.error(
                        "Start could not validate the settings "
                        f"({type(exc).__name__}: {exc}) — nothing was started.")
                    self._set_running_ui(False)
                except (tk.TclError, RuntimeError, AttributeError):
                    pass
        try:
            self.root.after(60, _guarded_validate)
        except (tk.TclError, RuntimeError):
            self._starting = False
            try:
                self._set_running_ui(False)
            except (tk.TclError, RuntimeError, AttributeError):
                pass

    def _start_validate_and_go(self):
        """Validate the Settings fields, then start the heavy stages."""
        _note_loading(self, "validate  -  settings checked  -  port free")
        if self._start_aborted_now():
            self._start_stage_abort()
            return
        try:
            self._ensure_settings_built()
        except Exception as exc:   # noqa: BLE001 — a failed builder means
            # the fields below DO NOT EXIST. The old 'pass' continued into
            # port_var.get() and raised AttributeError, so Start silently
            # died (and Settings looked empty). Abort visibly instead.
            self.log.error(
                "Settings could not be built — Start was aborted. "
                f"Click Settings and Retry ({type(exc).__name__}: {exc}).")
            try:
                self._reveal_on_start_error()
            except (AttributeError, tk.TclError):
                pass
            self._start_stage_abort()
            return
        _note_loading(self, "listener  -  binding 127.0.0.1  -  loopback only")
        cfg = self.cfg
        # per-field validation: the old shared try/except named the PORT
        # field for fragment errors like 0 or 256 (its range test chained
        # through `1 <= bad <= 65535`, which a bad fragment value fails).
        # VALIDATE BOTH, THEN COMMIT: cfg.port used to be assigned before
        # the fragment check, so a STUCK Start (fragment 0) still changed
        # the port the next save persisted - a setting applied by a Start
        # that never happened.
        # A MISSING FIELD FALLS BACK TO THE SAVED VALUE: the Settings tab is
        # lazy, and a partial build (or a duck-typed host) must not turn
        # Start into an AttributeError with no message.
        _port_raw = App._numeric_field_value(self, "port_var", "port")
        _frag_raw = App._numeric_field_value(self, "frag_var", "fragment_size")
        if False:   # (kept for diff clarity: see the deferred build below)
            pass
        port, _port_err = App._parse_int_field(
            _port_raw, *App._PORT_RANGE)
        frag, _frag_err = App._parse_int_field(
            _frag_raw, *App._FRAG_RANGE)
        if port is None:
            self.log.error("Local port " + _port_err + " "
                           f"(you typed \"{_port_raw}\").")
            self.log.info("Check the red-highlighted field in Settings.")
            self._reveal_on_start_error()
            # RELEASE THE LATCH: the validation runs AFTER the "Starting…"
            # repaint now, so an early return here would leave the button
            # disabled on "⏳ Starting…" forever.
            self._start_stage_abort()
            return
        if frag is None:
            self.log.error("Fragment size " + _frag_err + " "
                           f"(you typed \"{_frag_raw}\").")
            self.log.info("Check the red-highlighted field in Settings.")
            self._reveal_on_start_error()
            self._start_stage_abort()
            return
        cfg.port = port
        cfg.fragment_size = frag
        # these reads sat INDENTED INSIDE the except above (after its
        # return) — unreachable dead code, so strategy, proxy mode, DoH,
        # verbose, 'Remember', the tray setting, the excluded list and
        # the upstream field were NEVER read from the UI: the user edited
        # them and nothing changed
        cfg.strategy = self.strategy_var.get()
        if cfg.strategy not in ("smart", "chunk", "random"):
            cfg.strategy = "smart"
        # upstream proxy: the USER'S FIELD WINS. Detection only fills in
        # when the field is empty, and detected values are never written
        # back to the field or persisted (they would come back on the
        # next launch at HOME as if the user had typed them — chaining
        # through a dead LAN proxy, exactly what _upstream_gone exists
        # to prevent).
        field = self.upstream_var.get().strip()
        try:
            from .proxy import upstream_field_error
            _up_err = upstream_field_error(field)
        except Exception:              # noqa: BLE001 — validation is UX only
            _up_err = None
        if _up_err:
            self.log.error(f"Upstream proxy: {_up_err}")
            self._reveal_on_start_error()
            # RELEASE THE LATCH: the validation runs after the "Starting…"
            # repaint, so an early return must undo it, or the button
            # stays disabled on "⏳ Starting…" forever.
            self._start_stage_abort()
            return
        # SELF-LOOP GUARD: an upstream pointing at HookIP's OWN listen
        # address chains every connection into ITSELF (infinite proxy
        # recursion). Loopback upstreams at OTHER ports (a local
        # Clash/V2Ray) are legitimate and stay allowed.
        loop_err = _upstream_self_loop(field, int(cfg.port))
        if loop_err:
            self.log.error(loop_err)
            return
        # the field is stored VERBATIM (trimmed): _clean_upstream STRIPS
        # the user:pass@ part — using it here made the app silently DROP
        # the credentials the user typed for an authenticating corporate
        # proxy (every CONNECT then got a 407, and the 407 advisory told
        # them to enter exactly what the app was stripping). The proxy
        # layer parses scheme/creds per connection (_upstream_target/_
        # upstream_creds); nothing needs normalizing ahead of time.
        cfg.upstream_proxy = field
        self._user_upstream = cfg.upstream_proxy
        # tell the config which value is the USER's, so a save from ANY
        # thread (the proxy ticker persists strategy memory) writes that one
        # instead of a proxy this network detected
        cfg._persist_upstream = self._user_upstream or ""
        cfg._persist_upstream_set = True
        cfg.upstream_failover = bool(self.upfailover_var.get())
        _mv = getattr(self, "mvproxy_var", None)
        if _mv is not None:      # duck-typed callers have no form
            cfg.auto_moving_proxy = bool(_mv.get())
        _fsv = getattr(self, "fs_var", None)
        if _fsv is not None:
            cfg.fullscreen_allowed = bool(_fsv.get())
        cfg.proxy_mode = self.mode_var.get()
        # mode: validated like the strategy — a hand-edited settings.json
        # or a stray keystroke in an (accidentally editable) combobox
        # otherwise flowed into _apply_proxy_settings, whose else-branch
        # silently ran it as 'both', and cfg.save() persisted the invalid
        # value (the next launch sanitized it to 'manual' — a mode flip
        # the user never made)
        if cfg.proxy_mode not in ("manual", "pac", "both"):
            self.log.warn(f"Unknown proxy mode "
                          f"\"{cfg.proxy_mode}\" — using manual.")
            cfg.proxy_mode = "manual"
        # log retention: expires the on-screen entries AFTER the session
        # (the purge loop reads cfg, not the field). The old block sat
        # UNREACHABLE after an `except ... return` (dead code), so the
        # field the user typed was silently ignored.
        rv = getattr(self, "retention_var", None)
        if rv is not None:
            try:
                days = int(rv.get())
                if not (0 <= days <= 3650):
                    raise ValueError(days)
                cfg.log_retention_days = days
            except (ValueError, tk.TclError):
                self.log.error("Log retention must be 0–3650 days "
                               f"(you typed \"{rv.get()}\").")
                self.log.info("Check the red-highlighted field in Settings.")
                self._reveal_on_start_error()
                # RELEASE THE LATCH: the validation runs after the "Starting…"
                # repaint, so an early return must undo it, or the button
                # stays disabled on "⏳ Starting…" forever.
                self._start_stage_abort()
                return
        cfg.doh_enabled = self.doh_var.get()
        cfg.verbose = self.verbose_var.get()
        cfg.remember = self.remember_var.get()
        cfg.minimize_to_tray = self.tray_var.get()
        cfg.excluded = self._parse_excluded()
        self.log.verbose = cfg.verbose
        self._report_exclusions(cfg.excluded)
        prev_port = getattr(self, "_live_port", None)
        self.log.info(f"Starting proxy on 127.0.0.1:{cfg.port} …")
        if prev_port and prev_port != cfg.port:
            self.log.info(f"Proxy port switched: {prev_port} → {cfg.port} "
                          "— change noted for diagnostics.")
        # restricted-network support: if Windows already points at the
        # network's own proxy (WPAD/PAC or manual), HookIP must tunnel
        # THROUGH it — direct connects are blocked on such Wi-Fi
        try:
            prev = winproxy.read_current()
        except OSError:
            prev = {}
        # detection runs on a WORKER: the PAC fetch alone can take up to
        # 4 s and used to freeze the window on every Start (and a
        # malformed AutoConfigURL raising ValueError used to abort Start
        # outright). _via_upstream reads cfg.upstream_proxy per-connection,
        # so the result can be applied when it arrives.
        net_proxy = ""
        try:
            # registry-form only on the UI thread (instant); the PAC fetch
            # (up to 4 s) belongs to the worker below
            net_proxy = winproxy.detect_network_proxy(prev, pac=False)
        except Exception as exc:  # noqa: BLE001 — never abort Start
            self.log.debug(f"network-proxy detection failed: "
                           f"{type(exc).__name__}: {exc}")
        # the FIELD wins: detection fills in only when the user typed
        # nothing (runtime value — never persisted, see _cfg_save)
        if net_proxy and not cfg.upstream_proxy:
            cfg.upstream_proxy = net_proxy
        # remember what DETECTION set, so a stale detected value can be
        # cleared later without touching a proxy the USER typed
        self._detected_upstream = net_proxy if (net_proxy and
                                                not self._user_upstream) else None
        if net_proxy and not self._user_upstream:
            self._announce_upstream(net_proxy)
        elif self._user_upstream:
            self.log.info(
                "Using the upstream proxy you entered "
                f"({winproxy.mask_proxy(self._user_upstream)}) — network "
                "detection skipped for chaining.")

        # from here on the Start is heavy (encrypted backup, restore script
        # with fsync, DPAPI config save, watchdog, toast): hand it to the
        # scheduled stage. The "Starting…" state was already painted BEFORE
        # the validation above, so a drag started right after the click has
        # a free event loop from the first millisecond.
        try:
            self.root.after(120, self._start_proxy_go, prev, net_proxy)
        except (tk.TclError, RuntimeError):
            self._starting = False
            self._start_aborted = True
            try:
                self._set_running_ui(False)
            except (tk.TclError, RuntimeError, AttributeError):
                pass

    def _sync_live_port_ui(self):
        """Reflect the ACTUAL listener port after a fallback bind.

        The header badge and the Settings field are visible state: leaving
        them on the failed configured port made the app claim a dead
        endpoint while traffic used another one.
        """
        port = int(getattr(self.cfg, "port", 0) or 0)
        if port <= 0:
            return
        try:
            self.port_badge.configure(text=f"127.0.0.1:{port}")
        except (tk.TclError, AttributeError):
            pass
        try:
            if getattr(self, "port_var", None) is not None:
                self.port_var.set(str(port))
        except (tk.TclError, AttributeError):
            pass

    def _reveal_on_start_error(self):
        """A Start that fails validation while the window is hidden to the
        tray used to be a silent dead end: the reason was logged into a
        window the user could not see (the tray Start click just appeared
        to do nothing). Bring the window up so the red field and the log
        line are actually visible."""
        try:
            if not self.root.winfo_viewable():
                self._show_self()
        except (tk.TclError, RuntimeError):
            pass

    def _start_proxy_go(self, prev, net_proxy):
        """Phase 2: the actual startup sequence (runs after the window
        repainted the 'Starting…' state). Receives phase 1's registry
        snapshot (prev) and detected network proxy (net_proxy)."""
        # close race: on_close (tray Exit, session-end) sets _closing and
        # then destroys the root — a phase-2 callback firing in that
        # window would APPLY the system proxy while the app is exiting,
        # leaving Windows pointed at a proxy whose owner is gone (the
        # exact broken-internet state the crash restore exists for)
        if self._start_aborted_now():
            # ABORTED (Stop pressed during 'Starting…', or the app is
            # closing): never engage the system proxy for a start the user
            # cancelled — that used to leave Windows pointed at HookIP
            # right after they pressed Stop.
            self._start_stage_abort()
            return
        cfg = self.cfg

        def _late_detect(prev_vals=prev):
            """Runs in the background after every Start — both to catch a
            slow LAN PAC fetch and to notice the network's proxy GONE
            (HookIP used to keep chaining through a dead LAN proxy
            forever after the user left the restricted Wi-Fi)."""
            try:
                found = winproxy.detect_network_proxy(prev_vals)
            except Exception:
                return
            if found and self.proxy is not None and \
                    not getattr(self.cfg, "upstream_proxy", ""):
                # the race: running is only set AFTER apply_*/watchdog.start,
                # so a fast LAN PAC fetch arrived while running was still
                # False and was DROPPED — the bypass list was already
                # written with the excluded domains. self.proxy is set as
                # soon as the server is listening: gate on THAT instead.
                self.cfg.upstream_proxy = found
                self._detected_upstream = found
                self._announce_upstream(found)
                # re-apply the system proxy WITHOUT bypass entries
                # (restricted network: DIRECT is blocked, user
                # exclusions must not go direct) — main thread only
                self._ui_queue.put(("reapply", ()))
            elif not found and self.proxy is not None:
                # the network no longer publishes a proxy: a DETECTION-set
                # upstream is stale, a user-typed one stays (_upstream_gone
                # decides; keeps this closure thin and unit-testable)
                self._upstream_gone()

        threading.Thread(target=_late_detect, daemon=True).start()
        try:
            from .proxy import ProxyServer   # deferred (exe load speed)
            self.proxy = ProxyServer(cfg, self.log, self.stats, self.pac_token)
            self.proxy.on_accept_death = self._on_accept_death
            self.proxy.start(allow_fallback=True)
            self._live_port = cfg.port
            self._sync_live_port_ui()
        except OSError as exc:
            self.log.error(f"Cannot bind port {cfg.port}: {exc}")
            self.proxy = None
            self._starting = False
            self._set_running_ui(False)
            return

        # THE REST OF THE START RUNS IN STAGES: this used to be ONE
        # synchronous block - DPAPI backup + fsync, registry writes, two
        # watchdog processes, the env broadcast and the config save. Measured
        # at several hundred milliseconds on a slow disk, during which Tk
        # processed NO event at all: a user who clicked Start and then
        # dragged or resized the window saw it frozen (the reported "freeze
        # when I start and move the window"). Each stage hands the event
        # loop a turn, so Configure events are handled between them.
        self._start_stage_apply(prev, net_proxy, cfg)

    def _start_aborted_now(self):
        """True when a Start must stop where it is (Stop pressed / closing)."""
        return bool(getattr(self, "_close_done", False)
                    or getattr(self, "_start_aborted", False)
                    or (getattr(self, "_closing", None)
                        and self._closing.is_set()))

    def _start_stage_apply(self, prev, net_proxy, cfg):
        """Stage 2 of Start: system proxy + crash safety (then stage 3)."""
        _note_loading(self, "system  -  Windows -> HookIP  -  belt armed")
        if self._start_aborted_now():
            self._start_stage_abort()
            return
        try:
            self.log.info("Current system proxy: " + winproxy.describe(winproxy.read_current(), self.pac_token))
            # on restricted networks DIRECT is blocked: keep excluded domains
            # OUT of the bypass lists or they would break (round-2 finding)
            bypass = None if net_proxy else cfg.excluded
            _t_sys = time.perf_counter()
            self._apply_proxy_settings(cfg, bypass)
            # THE REGISTRY NOW POINTS AT US - say so BEFORE arming the
            # watch. Everything gated on "running" (the kernel watch below,
            # the queued re-apply, the drift guard) used to stay blind for
            # the whole of stage 2->3, which is precisely the window in
            # which another tool can take the entry away. `running` still
            # means "Start finished"; this flag means "the entry is ours".
            self._proxy_engaged = True
            self._restore_cmd_skip = False   # fresh Start: re-evaluate
            # RunOnce FIRST: from the moment the registry points at HookIP,
            # a crash needs a recovery path — the watchdog covers the
            # running window, RunOnce covers the sign-in after a power
            # loss, but between apply_* and watchdog.start there was NO
            # recovery at all (a crash in those milliseconds left the
            # system proxy pointing at a dead port with nothing to fix it).
            self.log.ok("System proxy configured. "
                          f"(system proxy + encrypted "
                          f"backup in "
                          f"{time.perf_counter() - _t_sys:.2f} s)")
            # ARM THE CHANGE WATCH NOW: the system proxy is engaged, so from
            # this moment any write to that key - by Windows, a policy, or
            # another tool - is signalled by the kernel instead of being
            # sampled up to a second later (or missed entirely when it is
            # reverted quickly).
            _arm = getattr(self, "_start_reg_watch", None)
            if callable(_arm):
                _arm()
            self.watchdog.start(cfg.port)
            # the watchdog can die at birth (AV heuristic, broken cwd) and
            # respawns once internally — 'crash protection active' used to
            # be logged even when zero children actually survived
            n_w = self.watchdog.watchers()
            (self.log.ok if n_w >= 2 else self.log.warn)(
                f"Crash protection: {n_w}/2 watchdog process(es) watching "
                "this session (heartbeat monitored).")
            # WEAK-SPOT CHECK: HookIP sets the per-user WinINET proxy. Apps
            # that use the SERVICE-level WinHTTP proxy instead bypass
            # HookIP entirely — on a filtered network (school/corporate)
            # they connect straight into the filter and 'refuse to
            # connect' even while HookIP works perfectly for everything
            # else. Warn once per start so the cause is diagnosable.
            # WEAK-SPOT CHECK (off the UI thread): HookIP sets the
            # per-user WinINET proxy, but apps using the SERVICE-level
            # WinHTTP proxy bypass HookIP entirely. The netsh probe costs
            # ~130 ms — it used to run INLINE on the Start path and froze
            # the 'Starting…' window; a moment later the same warning
            # still appears, from a worker.
            threading.Thread(target=self._winhttp_weakspot_probe,
                             daemon=True).start()
        except winproxy.BackupError as exc:
            # A FAILED BACKUP must not leave a half-started proxy: the
            # apply_* calls abort BEFORE any registry write, so nothing
            # was changed — stop the proxy and leave the user's settings
            # exactly as they were.
            self._handle_backup_error(exc)
            self._starting = False
            self._set_running_ui(False)
            return
        except Exception as exc:  # noqa: BLE001 — nothing after the proxy is
            # up may kill the startup sequence: Windows already routes
            # through HookIP here, so the running flag and the UI MUST be
            # set regardless (a non-OSError used to leave the app looking
            # 'stopped' while the system proxy was live)
            self.log.warn(f"System proxy not fully configured: "
                          f"{type(exc).__name__}: {exc}")

        # STAGE BOUNDARY: give the event loop a turn before the env
        # broadcast + config save (both disk/registry work).
        try:
            self.root.after(1, self._start_stage_finish, cfg)
        except (tk.TclError, RuntimeError):
            self._start_stage_finish(cfg)

    def _start_stage_abort(self):
        """A Start cancelled between stages: undo the "starting" state."""
        self._starting = False
        self._start_aborted = False
        _cancel = getattr(self, "_loading_cancel", None)
        if _cancel is not None:
            _cancel()
        try:
            self._set_running_ui(False)
        except (tk.TclError, RuntimeError, AttributeError):
            pass

    def _start_stage_finish(self, cfg):
        """Stage 3 of Start: CLI env, config save, UI ready, announcements."""
        if self._start_aborted_now():
            self._start_stage_abort()
            return
        # CLI-tool routing is part of START, not a later guard tick:
        # enabling it while stopped must apply the env entries NOW, and
        # disabling it must clear a previous crash's leftovers — before
        # we claim 'ready'.
        self._sync_cli_env_on_start(cfg)
        if cfg.remember:
            # save() reports failure with False (nothing raises); the
            # warning is emitted once per session by _cfg_save
            self._cfg_save("Start")
        else:
            # user chose not to remember — forget any previously stored
            # settings AND the encrypted recovery copy. Removing only the
            # primary would make the next launch resurrect the old settings
            # from settings.json.bak, contradicting the user's choice.
            for _p in (SETTINGS_PATH, SETTINGS_PATH + ".bak"):
                try:
                    if os.path.isfile(_p):
                        os.remove(_p)
                except OSError:
                    pass
        self.running = True
        self._starting = False
        _watch_sight(self)          # armed once Start really engaged
        self._warn_filter_dns()
        self._set_running_ui(True)
        _done = getattr(self, "_loading_finish", None)
        if _done is not None:
            _done()
        # the READY announcement: the button was 'Starting…' — say in
        # plain words (and with the measured time) that HookIP is up
        try:
            elapsed = time.time() - self._start_t0
        except (AttributeError, KeyError):
            elapsed = 0.0
        self.log.ok(
            f"HookIP is ready — proxy running on 127.0.0.1:{cfg.port} "
            f"(startup took {elapsed:.1f} s). Internet traffic is now "
            "protected.")
        # VPN awareness: say HONESTLY what HookIP does and does not add
        # while a full-tunnel VPN (e.g. Cloudflare WARP) is up — the user
        # asked 'do they conflict?' too often for this to stay invisible.
        # peek() = cache only: no subprocess on the Start path (the
        # pill's worker refresh keeps the cache warm; without a cached
        # answer we simply say nothing yet)
        try:
            vpn_state = vpndetect.peek()
        except Exception:
            vpn_state = None
        protect_msg = (f"Proxy running on 127.0.0.1:{cfg.port}.\n"
                       "Close (X) hides to the tray; Stop restores your "
                       "internet.")
        # mode == 'off' (installed, disconnected) is NOT a VPN: no pill,
        # no 'VPN active' claim, no toast — HookIP is doing the work
        if vpn_state and vpn_state.get("mode") != "off":
            self.log.info(
                f"VPN detected: {vpn_state.get('name') or vpn_state.get('kind')} "
                f"({vpn_state.get('detail')}) — "
                + vpndetect.why_text(vpn_state))
            self._ui_queue.put(("vpn", (vpn_state,)))
            protect_msg += ("\nVPN active: "
                            + vpndetect.why_text(vpn_state).split(". ")[0] + ".")
        notify.notify("HookIP is protecting you", protect_msg,
                      expiration_min=15, silent=True)
        # restricted-network probe (captive portals, proxy-only Wi-Fi):
        # direct, unproxied NCSI test — this is exactly the path app
        # installers and Windows services use, so its failure predicts
        # 'app install refuses to connect'
        threading.Thread(target=self._captive_probe, daemon=True).start()

    def _winhttp_weakspot_probe(self):
        winproxy.set_thread_description("hookip-winhttp-probe")
        """The SERVICE-level WinHTTP proxy check, off the UI thread (the
        netsh subprocess costs ~130 ms — inline it froze the 'Starting…'
        window on every Start). Warn-only, once per Start; never raises."""
        try:
            _wh = winproxy.winhttp_proxy_string()
        except Exception: # noqa: BLE001 — diagnostics are best-effort
            return
        if _wh:
            # STALE WinHTTP entries are the classic "an app refuses to
            # connect while HookIP is on": the field points at a proxy
            # that is not listening any more (an old HookIP session, a
            # removed VPN, a closed Fiddler), so every WinHTTP client gets
            # a refused connection — even though the system proxy is
            # fine. Say that plainly and, when the target is
            # unreachable, call it out as the cause.
            stale = winproxy.winhttp_target_dead(_wh)
            # OFFICE/TEAMS: Microsoft 365 sign-in and update helpers are
            # WinHTTP clients. With a WinHTTP proxy set they never touch
            # HookIP - they go straight to the value (often a school or
            # VPN proxy that is gone), and Teams loops on "Signing in..."
            # or refuses to connect while HookIP looks fine. Naming that
            # specifically is the difference between "HookIP is broken"
            # and "one Windows setting has to be cleared".
            self.log.warn(
                f"Windows WinHTTP proxy is set to {_wh} — apps that use "
                "the service-level proxy (Microsoft 365/Teams sign-in, "
                "some games, launchers, updaters) bypass HookIP and hit "
                "it directly"
                + ("; NOTHING is listening there, so those apps get "
                   "'connection refused' until it is cleared"
                   if stale else "") +
                ". If Teams or an app refuses to connect while HookIP is "
                "on, clear it in an ADMIN terminal: 'netsh winhttp "
                "reset proxy'."
                # THE NO-ADMIN PATH FIRST (the product promise): an app
                # with its own network stack or proxy setting never reads
                # either Windows proxy, so "clear the WinHTTP entry" would
                # not help it. Naming that here is what stops the user
                # clearing a working setting for the wrong app.
                " Apps with their own networking stack or in-app proxy "
                "setting (some game clients, VPN-ish launchers) never read "
                "Windows' proxy at all - set HookIP 127.0.0.1:"
                + str(int(getattr(getattr(self, "cfg", None), "port", 0)
                          or 0) or "your port")
                + " inside that app instead. Everything else needs no admin "
                "step: only clearing the stale entry above does.")
            self._winhttp_weak = str(_wh)
            # A LOG LINE ALONE IS NOT ENOUGH for this class of report: the
            # user sees a game/launcher "connect but receive nothing",
            # and the cause is an app that never asks HookIP at all. One
            # toast per session names the symptom and the exact fix.
            if not getattr(self, "_winhttp_toast_done", False):
                self._winhttp_toast_done = True
                try:
                    notify.notify(
                        "HookIP - an app may bypass it",
                        f"Windows has a service-level proxy ({_wh}). "
                        "Microsoft 365/Teams sign-in, games, launchers "
                        "and updaters that use it skip HookIP, so they "
                        "can connect and then receive nothing (Teams "
                        "stalls on 'Signing in...'). Fix (admin): "
                        "netsh winhttp reset proxy",
                        timeout_s=20, expiration_min=60)
                except Exception:      # noqa: BLE001 - a toast is optional
                    pass
        else:
            self._winhttp_weak = ""

    def _captive_probe(self):
        winproxy.set_thread_description("hookip-captive-probe")
        try:
            s = socket.create_connection(("www.msftconnecttest.com", 80), timeout=6)
            s.sendall(b"GET /connecttest.txt HTTP/1.1\r\nHost: "
                      b"www.msftconnecttest.com\r\nConnection: close\r\n\r\n")
            resp = b""
            s.settimeout(6)
            while b"\r\n\r\n" not in resp and len(resp) < 16384:
                try:
                    part = s.recv(4096)
                except socket.timeout:
                    break
                if not part:
                    break
                resp += part
            s.close()
            head, _, body = resp.partition(b"\r\n\r\n")
            location = ""
            for line in head.decode(errors="replace").split("\r\n")[1:]:
                if line.lower().startswith("location:"):
                    location = line.split(":", 1)[1].strip()
            if b"Microsoft Connect Test" in body and not location:
                self.log.debug("Restricted-network probe: direct unproxied "
                               "internet works.")
            else:
                first = resp.split(b"\r\n", 1)[0].decode(errors="replace").strip()
                portal = f" Portal login page: {location}" if location else ""
                self.log.warn(
                    "This network looks RESTRICTED or behind a captive "
                    "portal (probe answered: " + (first or "no data") + ")."
                    + portal +
                    " Log into the network's portal in a browser first — "
                    "until then app installs and Store downloads may "
                    "refuse to connect. Stopping HookIP also removes any "
                    "interference from our side.")
                if not bool(getattr(self.cfg, "env_proxy", False)):
                    self.log.info(
                        "If command-line tools (git, curl, pip, npm) refuse "
                        "to connect here, they ignore the system proxy — "
                        "enable 'Route command-line tools too' in Settings "
                        "so they connect through HookIP instead.")
                if location:
                    # once per session: every Start re-probed and re-toasted
                    # the SAME portal (the 30 s dedupe only gates rapid
                    # retries); the log still records every detection
                    if not getattr(self, "_portal_toasted", False):
                        self._portal_toasted = True
                        notify.notify("HookIP — captive portal detected",
                                      "This Wi-Fi wants you to log in first. "
                                      "Open: " + location[:120], timeout_s=15,
                                      expiration_min=60)
        except OSError as exc:
            from .proxy import _os_refused
            if _os_refused(exc):
                # The OS refused the SOCKET, so this probe proves nothing
                # about the network: a local firewall blocks HookIP.exe and
                # the old text told the user their network "limits direct
                # traffic" (MiniWall-style 'block everything' report).
                self.log.warn(
                    "Direct internet probe refused by WINDOWS (access "
                    "denied, WinError 10013): a local firewall or security "
                    "policy is blocking HookIP.exe itself. This is not a "
                    "limited network; allow HookIP.exe in that product's "
                    "app rules (or set it to 'ask' rather than 'block').")
                return
            self.log.warn(
                "Direct unproxied internet probe failed (" + str(exc) + "). "
                "This network limits direct traffic — app installs (Store "
                "downloads, Windows services) do not go through HookIP and "
                "may refuse to connect here regardless of the proxy. Browsing "
                "through HookIP is unaffected.")
            if not bool(getattr(self.cfg, "env_proxy", False)):
                self.log.info(
                    "If command-line tools (git, curl, pip, npm) refuse to "
                    "connect here, they ignore the system proxy — enable "
                    "'Route command-line tools too' in Settings.")
        except Exception as exc:  # noqa: BLE001 — a probe must never crash
            # its worker thread (an unexpected error here used to surface as
            # a dead thread with no explanation)
            self.log.debug(f"Restricted-network probe stopped: "
                           f"{type(exc).__name__}: {exc}")

    def _previous_session_tail(self, max_lines=80):  # noqa: D401
        """Decrypted last lines of the PREVIOUS session log, or "".

        A crash bundle used to start at "HookIP started" - the crash itself
        only appeared in the NEXT session's file. This reads the newest
        older .hlog (decrypted line by line) so the report shows what led
        up to the death. Never raises."""
        try:
            from . import dataguard
            mine = os.path.basename(getattr(self, "_log_file", "") or "")
            cands = []
            for name in os.listdir(self._log_dir):
                if not name.endswith(".hlog") or name == mine:
                    continue
                full = os.path.join(self._log_dir, name)
                try:
                    cands.append((os.path.getmtime(full), full))
                except OSError:
                    continue
            if not cands:
                return ""
            cands.sort(reverse=True)
            text, _st = App._decrypt_log_file(self, cands[0][1])
            lines = [ln for ln in text.splitlines()
                     if ln and not ln.startswith(("HookIP session log",
                                                  "(Decrypted",
                                                  "(<"))]
            return "\n".join(lines[-max_lines:])
        except Exception:      # noqa: BLE001 - context is best effort
            return ""

    def _restore_belt_tick(self):
        """While the proxy runs, keep the crash-restore belt REAL.

        Runs on a WORKER thread (registry writes must never touch the UI
        thread); the note comes back through the UI queue. `_belt_busy` is
        cleared HERE in a finally, so one slow check can neither wedge the
        scheduler nor let threads pile up."""
        try:
            if not getattr(self, "running", False):
                return
            ok = winproxy.ensure_restore_safety()
            if not ok:
                self._ui_queue.put(("restore_belt", ("failed",)))
        except Exception:      # noqa: BLE001 - a repair must never crash
            pass
        finally:
            self._belt_busy = False

    def _restore_belt_note(self, what):
        try:
            if what == "failed":
                self.log.warn(
                    "The crash-recovery entry that restores your internet "
                    "after a crash could not be confirmed — if Windows ends "
                    "HookIP abruptly, disconnect/reconnect or press Restore "
                    "internet after restarting.")
        except Exception:      # noqa: BLE001
            pass

    def _watch_forced_stop(self):
        """Wait for the watchdog's "you were wedged, stop" signal.

        Runs on its own thread so it works even while the UI thread is
        stuck; the stop itself is queued for the main thread."""
        h = getattr(self, "_forced_stop_handle", None)
        try:
            while not self._closing.is_set():
                if winproxy.wait_forced_stop(h, 1000):
                    self._ui_queue.put(("forced_stop", ()))
                    return
        except Exception:      # noqa: BLE001 - the watcher must not die
            return

    def _on_forced_stop(self):
        """The watchdog restored the internet because HookIP stopped
        answering. Stop CLEANLY so the drift guard cannot re-apply the
        proxy it just lost (the restore/reapply flap)."""
        try:
            if getattr(self, "running", False):
                self.stop_proxy(tell_user=False)
            self.log.warn(
                "HookIP stopped responding and the watchdog restored your "
                "internet. The proxy was stopped so it cannot take the "
                "connection back — press Start to enable it again.")
        except Exception:      # noqa: BLE001 - never crash the stop path
            pass

    def _on_accept_death(self):
        """The listener died while Windows still points at it — without this
        hook the user's internet would be broken and the app would still say
        'Running'. Emergency: restore the original proxy setting so the user
        is never left without internet."""
        try:
            port = self.cfg.port
            cur_ok = winproxy.proxy_port_listening(port)
            self.running = False
            if cur_ok:
                # port is in use by something else (user started another proxy?) —
                # do NOT touch the system proxy, but do stop HookIP cleanly
                self.log.warn(f"Proxy is dead (listener gone) but a proxy is listening on :{port} now — "
                              "not ours, leaving system proxy alone.")
                notify.notify("HookIP — proxy stopped",
                              f"The proxy on port {port} stopped, but another service is listening there. "
                              "Your proxy settings were left unchanged.",
                              timeout_s=15, expiration_min=60)
                proxy = self.proxy
                if proxy:
                    try:
                        proxy.stop()
                    except Exception:
                        pass
                    self.proxy = None
                try:
                    self.watchdog.stop()
                except Exception:
                    pass
                self._ui_queue.put(("emergency_done", True))
                return

            self.log.error("Proxy listener died unexpectedly — restoring your "
                           "internet immediately.")
            notify.notify("HookIP — proxy crashed",
                          "The proxy stopped unexpectedly. Restoring your internet settings...",
                          timeout_s=12)
            self._emergency_restore()
        except Exception as e:
            self.log.error(f"Accept-death handler failed: {e}")
            try:
                self._ui_queue.put(("emergency_done", False))
            except Exception:
                pass

    def _emergency_restore(self):
        """Stop everything and put Windows back on the user's own settings,
        even if the proxy object is half-dead."""
        self.running = False
        proxy = self.proxy
        try:
            if proxy:
                try:
                    proxy.stop()
                except Exception:
                    pass
                self.proxy = None
            try:
                self.watchdog.stop()
            except Exception:
                pass
            restored = False
            try:
                if winproxy.has_backup():
                    restored = winproxy.restore_from_file()
                    if not restored:
                        restored = winproxy.restore_from_cmd()
                    if not restored:
                        # Last resort: clear HookIP's proxy pointing so the
                        # user gets a direct connection back, even if we
                        # couldn't restore the exact previous settings.
                        try:
                            winproxy.remove_proxy()
                            restored = True
                            self.log.warn("Emergency restore: backup could not be applied; "
                                          "cleared proxy settings to direct connection as a last resort.")
                        except Exception:
                            restored = False
                else:
                    try:
                        winproxy.remove_proxy()
                        restored = True
                    except Exception:
                        restored = False
            except Exception as exc:
                self.log.error(f"Emergency restore attempt failed: {exc}")
                restored = False

            # Persist strategy memory after system proxy is back, matching
            # the normal stop path. The accept thread is dying, but this is
            # a small write and better than losing learned strategies.
            try:
                if proxy:
                    proxy.persist_strat_memory()
            except Exception:
                pass

            if restored:
                try:
                    winproxy.clear_runonce()
                except Exception:
                    pass
                # the emergency path is exactly when a stale HTTP_PROXY
                # would hurt: the proxy is dead, git/curl/pip would all fail
                try:
                    _c_ok, _c_detail = winproxy.clear_user_env_proxy(
                        self.cfg.port,
                        excluded=_cli_env_excluded(self.cfg))
                    self._env_clear_result(_c_ok, _c_detail, "emergency restore")
                except Exception as _c_exc:   # noqa: BLE001
                    self.log.warn("CLI-tool env cleanup after the emergency "
                                  "restore failed: "
                                  f"{type(_c_exc).__name__}: {_c_exc}")
                self.log.ok("Emergency restore done — internet is back.")
                notify.notify("HookIP — internet restored",
                              "The proxy stopped unexpectedly; your original internet settings were restored.",
                              timeout_s=12)
            else:
                self.log.error("Emergency restore could not restore your internet settings. "
                               "Check Settings > Network & internet > Proxy, or run: "
                               + winproxy.RESTORE_CMD)
                notify.notify("HookIP — restore may have failed",
                              "The proxy stopped unexpectedly and HookIP could not confirm your internet settings were restored. "
                              "Check Settings > Network & internet > Proxy.",
                              timeout_s=30)
        except Exception as exc:
            self.log.error(f"Emergency restore failed: {exc}")
        # UI refresh happens on the main thread via _pump_ui ("emergency_done")
        # — this hook runs on the accept thread and must not touch Tk directly


    def _refresh_vpn_pill(self):
        winproxy.set_thread_description("hookip-vpn-watch")
        """Best-effort VPN detection for the header pill. Runs on a worker
        thread (tasklist + optional warp-cli are subprocesses); the UI is
        updated via the pump queue. Re-arming happens ONLY on the main
        thread (_vpn_refresh_loop) — the old version called
        self.root.after(...) from this WORKER, a cross-thread Tcl call
        (undefined behavior, can crash the interpreter).

        Also the ON/OFF watcher: the result is compared with the previous
        one and a real connected→not-connected (or the reverse) transition
        is logged AND toasted — the user flipping their VPN should see
        HookIP notice (the pill HIDES for an off VPN, so without the
        toast an off transition looked like the pill just vanish)."""
        if self._closing.is_set():
            return
        try:
            # force=True: the watcher's WHOLE JOB is noticing changes —
            # a cached 'no VPN' answer is trusted 5 minutes, which would
            # delay a VPN being switched ON by up to 5.5 min (30 s loop
            # + stale cache). The forced probe re-populates the cache
            # for every other caller (Start toast, diagnostics).
            state = vpndetect.detect(force=True)
        except Exception:
            state = None
        # transitions are compared on the worker (pure dict logic in
        # vpn.py) and only their EFFECTS (log, toast, pill) reach the UI.
        # The BASELINE is the first COMPLETED probe: transition_note()
        # treats prev=None as the baseline (no toast on the first
        # answer), so the app must track "never probed" separately —
        # otherwise a VPN connecting after a probe that found nothing
        # would be swallowed: nothing -> connected would look like a
        # first observation and never toast
        try:
            if not getattr(self, "_vpn_baseline_set", False):
                self._vpn_baseline_set = True
                self._last_vpn_state = state
                note = None
            else:
                prev = self._last_vpn_state
                note = vpndetect.transition_note(prev, state)
                self._last_vpn_state = state
            if note:
                level, title, body = note
                getattr(self.log, level, self.log.info)(
                    f"VPN: {title} — {body}")
                try:
                    notify.notify(title, body, timeout_s=15)
                except Exception:      # noqa: BLE001 — toast is best effort
                    pass
        except Exception:              # noqa: BLE001 — never breaks the pill
            pass
        self._ui_queue.put(("vpn", (state,)))

    def _vpn_refresh_loop(self):
        # Periodic re-check. A VPN transition needs a quick probe, but on
        # a machine with NO VPN the tasklist (plus adapter probe) every
        # 30 s is pure idle CPU. Poll 30 s only while a VPN is present;
        # fall back to 60 s when the last answer was 'none'.
        try:
            _has_vpn = getattr(self, "_last_vpn_state", None) is not None
            self.root.after(30 * 1000 if _has_vpn else 60 * 1000,
                            self._vpn_refresh_loop)
        except (RuntimeError, tk.TclError):
            return
        threading.Thread(target=self._refresh_vpn_pill, daemon=True).start()

    # ---- location change: restricted networks differ per site -------------
    _NETCHECK_INTERVAL = 15.0          # seconds between signature polls

    def _start_network_watch(self):
        """Watch for the computer MOVING between networks (Wi-Fi ↔ Ethernet
        ↔ hotspot). The per-host adaptivity state — remembered strategies,
        DPI-kill memory, fail caps, DNS/CDN caches — is learned on ONE
        network; carrying it to the next one causes refusals that depend
        on the previous location: a remembered 'raw' strategy disables
        fragmentation exactly on the filtered network where it matters,
        and cached CDN IPs from another region refuse connections or
        fail TLS. A changed network signature resets all of it."""
        self._net_sig = (winproxy.network_signature() + "|"
                         + winproxy.network_identity())
        self._net_thread = threading.Thread(target=self._network_watch_loop,
                                            name="hookip-netwatch", daemon=True)
        self._net_thread.start()

    def _network_watch_loop(self):
        winproxy.set_thread_description("hookip-netwatch")
        # worker thread: a 60 s cadence HKLM read is microseconds; the
        # reset itself touches proxy/resolver locks only (no Tk)
        last = self._net_sig
        while not self._closing.is_set():
            if self._closing.wait(self._NETCHECK_INTERVAL):
                return
            # DRIFT CHECK (sleep/resume self-repair): while the proxy is
            # running, the system settings must still point at HookIP. A
            # watchdog restore after standby, a policy push or another
            # tool can take the proxy away SILENTLY — the app used to
            # keep claiming protection it no longer had (the reported
            # 'closed the laptop, came back, no internet and HookIP
            # never noticed'). The repair itself runs on the MAIN thread.
            if self.running and self.proxy is not None:
                try:
                    cur = winproxy.read_current()
                    reason = self._proxy_tamper_reason(cur)
                    _port = (getattr(self, "_live_port", None)
                             or getattr(getattr(self, "cfg", None), "port", 0))
                    ours = winproxy._is_ours(
                        cur, _port, getattr(self, "pac_token", ""))
                    # A CONNECTED VPN OWNS THE SETTING: it rewrites WinINET
                    # by design, so this loop used to queue a "repair" every
                    # 15 s, burn the 3-per-10-min budget and finally blame a
                    # program that was doing its job (or write HookIP's
                    # proxy over the tunnel's). Same gate as the fast guard.
                    # getattr: duck-typed test apps do not implement it.
                    _vpn_owns = bool(getattr(self, "_vpn_owns_now",
                                             lambda: False)())
                    if not _vpn_owns and (not ours or reason):
                        self._ui_queue.put(("reapply_drift", (reason,)))
                except Exception:
                    pass                # unreadable registry — next tick
            try:
                sig = (winproxy.network_signature() + "|"
                       + winproxy.network_identity())
            except Exception:
                continue                # unreadable registry — no signal
            if sig == last:
                continue
            _was_offline = str(last).endswith("|if:-")
            _now_offline = str(sig).endswith("|if:-")
            if _now_offline and not _was_offline:
                try:
                    self.log.warn(
                        "Network disconnected / no default route — HookIP "
                        "keeps its local proxy armed and will re-detect as "
                        "soon as a network returns.")
                except Exception:
                    pass
            elif _was_offline and not _now_offline:
                try:
                    self.log.ok(
                        "Network reconnected — re-detecting the new "
                        "network (proxy/upstream/DNS state).")
                except Exception:
                    pass
            last = sig
            self._net_sig = sig
            try:
                self._apply_network_change()
            except AttributeError:
                # headless/duck-typed test App without the full method
                pass

    def _apply_network_change(self):
        """Worker-thread: the network identity changed. Reset the proxy's
        adaptive state when it is running, and always clear the persisted
        strategy memory — remembering site strategies from another
        location is exactly what caused location-dependent refusals."""
        # the PROXY reset comes FIRST: its maps are emptied under their
        # locks, so any in-flight persist_strat_memory snapshot from the
        # ticker can no longer re-write the old strategies into cfg after
        # our clear below (the old order — clear cfg, then reset — left a
        # microsecond window where the ticker's pre-reset snapshot
        # clobbered the clear; self-healing within 5 min, but avoidable)
        proxy = self.proxy
        if proxy is not None and self.running:
            try:
                proxy.reset_adaptive_state()   # logs its own 'Network changed' ok
                self.log.debug("network change: proxy adaptive state reset.")
            except Exception as exc:    # noqa: BLE001 — a reset must never kill the watcher
                self.log.debug(f"network-change reset failed: "
                               f"{type(exc).__name__}: {exc}")
        try:
            self.cfg.strat_memory = {}
        except Exception:
            pass                        # config copy semantics — never fatal
        if not (proxy is not None and self.running):
            self.log.ok("Network changed — per-site strategy memory from "
                        "the previous network cleared.")
            return
        # The NEW network's situation is NOT the old one's: re-detect its
        # mandatory proxy and re-probe restrictedness. Both used to run
        # ONLY at Start — a mid-session move to a restricted Wi-Fi or
        # Ethernet kept HookIP tunneling DIRECT (every connection
        # refusing) until the next manual Stop/Start, with no hint why.
        # Also reset the once-per-session portal-toast guard: a DIFFERENT
        # network's portal deserves its own notification.
        self._portal_toasted = False
        self._filter_dns_warned = False   # new network = new filter check
        threading.Thread(target=self._captive_probe, daemon=True).start()
        # 'FOLLOW A MOVING PROXY' NOW MEANS SOMETHING: the Settings option
        # was saved and read by NOTHING, so a user who turned it OFF still
        # had their upstream swapped under them on every Wi-Fi change (and
        # a user who left it ON saw no hint why the field changed).
        if not bool(getattr(self.cfg, "auto_moving_proxy", True)):
            try:
                self.log.info(
                    "Network changed — 'Follow a moving proxy' is OFF, so "
                    "the upstream proxy from Start is kept. Re-detect it on "
                    "the next Start, or enable the option in Settings.")
            except Exception:      # noqa: BLE001 - a note must never break
                pass
            return
        threading.Thread(target=self._redetect_on_network_change,
                         daemon=True).start()

    def _redetect_on_network_change(self):
        winproxy.set_thread_description("hookip-redetect")
        """Worker: the network changed while HookIP runs. Re-runs the SAME
        detection Start performs: the new network may require its own
        proxy (→ chain through it, re-apply without bypass entries) or the
        previous one may be gone (→ _upstream_gone clears detection-set
        values; a user-typed upstream stays, the field wins — same rule
        as Start). Never raises; stopped-before-applied races no-op."""
        try:
            prev = winproxy.read_current()
        except OSError:
            prev = {}
        try:
            found = winproxy.detect_network_proxy(prev)
        except Exception as exc:    # noqa: BLE001 — detection must never kill the watcher
            self.log.debug(f"network-change detection failed: "
                           f"{type(exc).__name__}: {exc}")
            return
        if self.proxy is None or not self.running:
            return                      # stopped while detection ran
        # the network just moved: old dead-upstream evidence is stale —
        # the circuit breaker probes again immediately
        try:
            self.proxy.reset_upstream_circuit()
        except Exception:           # noqa: BLE001 — adaptation must never kill re-detection
            pass
        cur = str(getattr(self.cfg, "upstream_proxy", "") or "")
        detected = getattr(self, "_detected_upstream", None)
        user_typed = bool(cur) and cur != detected
        if found and (not cur or (not user_typed and found != cur)):
            # replace a stale DETECTION-set upstream with the new
            # network's; a USER-typed one is never touched (field wins)
            changed = found != cur
            self.cfg.upstream_proxy = found
            self._detected_upstream = found
            if changed:
                self._announce_upstream(found)
            self._ui_queue.put(("reapply", ()))
        elif not found:
            self._upstream_gone()

    def _apply_vpn_state(self, state):
        """Main-thread: show/hide the VPN pill with the honest WHY.
        mode == 'off' (WARP installed but disconnected) hides the pill:
        an OFF VPN is not a VPN — showing '⛓ VPN' for it made the header
        lie while HookIP was doing all the actual work."""
        try:
            if state and state.get("mode") != "off":
                self.vpn_pill.configure(
                    text=f"⛓ VPN ({state.get('detail', 'active')})",
                    fg=MUTED)
                if not self.vpn_pill.winfo_manager():
                    self.vpn_pill.pack(side="left", padx=(0, 8))
                    # a pill appearing LATER is exactly when the header gets
                    # tight - the old threshold never re-ran here, so the
                    # new pill (and the port badge next to it) overlapped
                    _rf = getattr(self, "_reflow_header", None)
                    if _rf is not None:
                        _rf()
                vname = state.get("name") or state.get("kind")
                if self.vpn_tip:
                    self.vpn_tip.set_text(
                        f"VPN detected: {vname} — "
                        + vpndetect.why_text(state))
                else:
                    self.vpn_tip = Tooltip(
                        self.vpn_pill,
                        f"VPN detected: {vname} — "
                        + vpndetect.why_text(state))
            else:
                try:
                    if self.vpn_pill.winfo_manager():
                        self.vpn_pill.pack_forget()
                        _rf = getattr(self, "_reflow_header", None)
                        if _rf is not None:
                            _rf()
                except (tk.TclError, AttributeError):
                    pass
        except (tk.TclError, RuntimeError, AttributeError) as _v_exc:
            # a swallowed VPN-state error used to hide a broken pill
            # silently; keep it at debug so it is diagnosable, never noisy
            try:
                self.log.debug("VPN pill update failed: "
                               f"{type(_v_exc).__name__}: {_v_exc}")
            except Exception:      # noqa: BLE001
                pass

    def _apply_proxy_settings(self, cfg, bypass=None, fresh=True):
        # ONE apply call; the returned dict records the state HookIP
        # just wrote: the drift check compares the live registry against
        # this snapshot — _is_ours alone stays quiet when a foreign tool
        # flips ProxyEnable to 0 or appends a ProxyOverride entry (both
        # silently bypass the tunnel). A DOUBLE apply call used to run
        # the backup twice per start (two restore.cmd writes per Start).
        # TELL THE EVENT WATCH THIS IS OUR OWN WRITE: the kernel signals
        # the change-notification for HookIP's own apply too, and without
        # this every Start / repair would be classified as a stranger's
        # tamper and the repair would fight itself. getattr-guarded: this
        # runs on the Start path where a raise would leave the system
        # proxy half-configured, and duck-typed apps (tests) lack it.
        _note = getattr(self, "_note_own_proxy_write", None)
        if callable(_note):
            _note()
        applied = (winproxy.apply_manual(cfg.port, bypass=bypass, fresh=fresh)
                   if cfg.proxy_mode == "manual" else
                   winproxy.apply_pac(cfg.port, self.pac_token, fresh=fresh)
                   if cfg.proxy_mode == "pac" else
                   winproxy.apply_both(cfg.port, self.pac_token,
                                       bypass=bypass, fresh=fresh))
        self._applied_vals = (dict(applied)
                              if isinstance(applied, dict)
                              else getattr(self, "_applied_vals", None))
        # clearing WPAD is a second write to the same key
        _note = getattr(self, "_note_own_proxy_write", None)
        if callable(_note):
            _note()
        if winproxy.clear_wpad_bit():
            self.log.ok("Windows 'Automatically detect settings' (WPAD) was "
                        "ON — a network-published proxy would have quietly "
                        "overridden HookIP. Cleared for this session; your "
                        "original setting comes back on Stop.")

    def _proxy_tamper_reason(self, cur):
        """Describe (or None) how the live registry state differs from
        what HookIP's LAST apply wrote. WEAK SPOT FIXED: _is_ours alone
        stays quiet for two silent-bypass tampers that keep
        ProxyServer/AutoConfigURL pointing at HookIP — ProxyEnable
        flipped to 0 (every app goes DIRECT) and a foreign ProxyOverride
        entry (the named hosts go DIRECT). Registry reads only; the
        caller queues the repair to the main thread."""
        applied = getattr(self, "_applied_vals", None)
        if not applied:
            return None
        try:
            _ours_now = winproxy._is_ours(
                cur, getattr(self, "_live_port", None)
                or getattr(getattr(self, "cfg", None), "port", 0),
                str(getattr(self, "pac_token", "") or ""))
        except Exception:      # noqa: BLE001 - formatting helps only
            _ours_now = False
        for name in ("ProxyEnable", "ProxyServer", "ProxyOverride",
                     "AutoConfigURL"):
            # is-None normalize (NOT `or ""`): ProxyEnable=0 is falsy
            # and a plain `0 or ""` turned the tampered value into ""
            _w, _h = applied.get(name), cur.get(name)
            want = str(_w) if _w is not None else ""
            have = str(_h) if _h is not None else ""
            if want == have:
                continue
            # FORMAT-ONLY CHANGES ARE NOT TAMPER: a different ProxyServer
            # spelling that still points at HookIP, or a bypass list with
            # the same entries in another order/case, is what Windows
            # itself rewrites. The raw-string comparison produced false
            # ANTI-TAMPER warnings and needless re-applies.
            if name == "ProxyServer" and _ours_now and have:
                # a DIFFERENT SPELLING that still points at HookIP is a
                # format rewrite, not a bypass. An EMPTY/missing value is
                # still a real tamper even when mode "both" has our PAC.
                continue
            if name == "ProxyOverride" and (
                    _norm_proxy_override(want)
                    == _norm_proxy_override(have)):
                continue
            if name == "AutoConfigURL":
                # EXACT URL, not "the token appears in both": a forged
                # `http://evil/<token>.pac` (the token is readable in HKCU)
                # used to be skipped as a format rewrite, so the PAC bypass
                # was never repaired or warned about. _is_ours already
                # required the exact URL - the two checks now agree.
                _port = (getattr(self, "_live_port", None)
                         or getattr(getattr(self, "cfg", None), "port", 0))
                if winproxy.pac_url_is_ours(have, _port,
                                            getattr(self, "pac_token", "")):
                    continue
            if want != have:
                if name == "ProxyEnable" and want == "1" and have == "0":
                    return ("ProxyEnable was turned OFF while HookIP was "
                            "running (all apps bypass HookIP)")
                if name == "ProxyOverride":
                    return ("ProxyOverride (bypass list) was changed while "
                            "HookIP was running")
                return f"{name} was changed while HookIP was running"
        if (not getattr(self, "_restore_cmd_skip", False)
                and not os.path.isfile(winproxy.RESTORE_CMD)):
            return App._RESTORE_CMD_REASON
        return None


    # on-screen Activity log cap: the newest window is kept in the Text
    # widget; the full history lives in the encrypted session file (the
    # filter/export paths read _log_all, also tier-bounded)
    _LOG_SCREEN_MAX = 4000

    # anti-tamper throttle: toasts fire at most this often per signal
    _ANTITAMPER_ATTACH_TOAST = 1800.0   # 30 min for an attached debugger
    _ANTITAMPER_TOOL_TOAST = 3600.0     # 1 h for running RE tools

    def _hard_stop_for_debugger(self):
        """Stop the proxy after a definitive debugger attach.

        Runs on the UI thread via after(0): stop_proxy restores the system
        proxy (internet comes back) and persists memory; the app stays open
        with a latched Start refusal until it is restarted cleanly.
        """
        if not (getattr(self, "running", False)
                or getattr(self, "_starting", False)):
            return
        try:
            self.stop_proxy(tell_user=False)
        except Exception as exc:      # noqa: BLE001 - security path
            try:
                self.log.error(
                    f"Debugger stop: proxy could not be stopped cleanly: {exc}")
            except Exception:         # noqa: BLE001
                pass

    def _antitamper_tick(self):
        """Anti-debug watch, every dashboard tick. Warn-only: a debugger
        attached to HookIP or its watchdog children, or a known RE tool
        (x64dbg/x32dbg/IDA/dnSpy/Cheat Engine) running on the machine
        raises a throttled log warning + tray toast. Never changes
        behavior — a false positive must not break a working proxy."""
        now = time.time()
        # Remote-debugger checks are cheap but were run on EVERY dashboard
        # tick (500 ms on a high-tier machine). 5 s detection latency is
        # plenty and cuts three OpenProcess/CheckRemoteDebugger syscalls
        # per half-second to near zero.
        if now - getattr(self, "_antitamper_at", 0.0) < 5.0:
            return
        self._antitamper_at = now
        # the watchdog TWINS are tamper targets too (a debugger on a
        # child can kill crash protection / wipe the backup silently)
        wd = getattr(self, "watchdog", None)
        # Only LIVE watchdog children: a dead Popen can leave its PID in
        # _procs for a moment, and Windows may have recycled that PID for
        # an unrelated process. Checking a recycled PID could report a
        # debugger on an innocent app and raise a false anti-tamper alarm.
        child_pids = []
        for _p in getattr(wd, "_procs", None) or []:
            try:
                _pid = getattr(_p, "pid", None)
                if _pid and _p.poll() is None:
                    child_pids.append(_pid)
            except Exception:   # noqa: BLE001 — a dying child is not a signal
                continue
        child_pids = tuple(child_pids)
        own_attached = antidebug.definitive_debugger()
        attached = own_attached or antidebug.remote_debugger_attached(child_pids)
        if (own_attached and not antidebug.debug_env_allowed()
                and not getattr(self, "_debug_blocked", False)):
            # HARD BLOCK: a definitive debugger on THIS process can read the
            # DPAPI key material; stop the proxy immediately (restoring the
            # user's internet) and refuse future Start. Advisory process-name
            # scans never do this.
            self._debug_blocked = True
            self.log.error(
                "ANTI-TAMPER: a debugger is attached to HookIP. The proxy "
                "is being stopped so key material is not used under "
                "inspection. Restart HookIP without the debugger; "
                "HOOKIP_ALLOW_DEBUG=1 is the deliberate developer opt-out.")
            try:
                notify.notify(
                    "HookIP — proxy stopped (debugger)",
                    "A debugger was attached to HookIP. The proxy was "
                    "stopped to protect key material. Restart HookIP "
                    "without the debugger.", timeout_s=60)
            except Exception: # noqa: BLE001
                pass
            try:
                self.root.after(0, self._hard_stop_for_debugger)
            except (tk.TclError, RuntimeError, AttributeError):
                # FAIL OPEN INTO THE STOP: a window that is closing (or a
                # headless app) must not leave the proxy RUNNING with a
                # debugger attached and Start latched off - the old
                # after() raise skipped the stop entirely.
                self._hard_stop_for_debugger()
        elif (attached and now - getattr(self, "_dbg_attach_at", 0)
              > self._ANTITAMPER_ATTACH_TOAST):
            self._dbg_attach_at = now
            self.log.warn(
                "ANTI-TAMPER: a debugger is attached to a watchdog child "
                "— its crash protection/backup memory is visible. If this "
                "is not you, detach and restart HookIP.")
            try:
                notify.notify(
                    "HookIP — debugger detected",
                    "A debugger is attached to a HookIP watchdog process. "
                    "If this is not you, restart HookIP.",
                    timeout_s=30)
            except Exception: # noqa: BLE001
                pass
        tools = antidebug.debug_tool_processes() # cached ~1 min
        # TWO CONSECUTIVE SCANS: a tool that appears for one 5 s tick
        # (an installer, a helper launched by a legitimate app, a process
        # name collision) is not a tamper signal. A real RE tool persists;
        # only the second sighting warns/toasts.
        if tools and tuple(sorted(tools)) == getattr(
                self, "_dbg_tools_last", None):
            self._dbg_tool_hits = getattr(self, "_dbg_tool_hits", 0) + 1
        elif tools:
            self._dbg_tool_hits = 1
        else:
            self._dbg_tool_hits = 0
        self._dbg_tools_last = tuple(sorted(tools)) if tools else None
        if (tools and getattr(self, "_dbg_tool_hits", 0) >= 2
                and now - getattr(self, "_dbg_tools_at", 0)
                > self._ANTITAMPER_TOOL_TOAST):
            self._dbg_tools_at = now
            self.log.warn(
                "ANTI-TAMPER: reverse-engineering tool(s) are running on "
                "this machine: " + ", ".join(sorted(tools)) +
                ". HookIP keeps running, but its memory can be "
                "inspected by them.")
            try:
                notify.notify(
                    "HookIP — reverse-engineering tools detected",
                    ", ".join(sorted(tools)) +
                    " is running. HookIP memory can be inspected.",
                    timeout_s=30)
            except Exception: # noqa: BLE001
                pass
        # Diagnostics reads this
        self._antitamper_state = (attached, tools)

    def _filter_dns_env(self):
        """(filter addresses, commercial product name, NRPT rules, DoH hint).

        ONE read used by the Start notice and the Secure-DNS tooltip, so the
        log, the badge and the Diagnostics never describe the same machine
        differently. Never raises; empty values when nothing is found."""
        found: list = []
        product = ""
        rules: list = []
        sys_doh = ""
        try:
            from .winproxy import dns_servers as _dns_servers
            from .doh import filter_product_of, is_filter_dns_server
            for s in _dns_servers() or []:
                if is_filter_dns_server(s):
                    found.append(s)
                product = product or filter_product_of(s)
        except Exception:      # noqa: BLE001 - detection is best-effort
            pass
        try:
            from .doh import Resolver
            rules, sys_doh = Resolver._windows_dns_env()
        except Exception as exc:      # noqa: BLE001 - best effort only
            # NOT silent: a swallowed failure here reported "no filter" for
            # a device that had one (see the staticmethod's docstring)
            try:
                self.log.debug(f"DNS policy read failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:      # noqa: BLE001
                pass
        return found, product, list(rules or []), str(sys_doh or "")

    # the app samples the resolver's PENDING pinned-name mismatch (the proxy
    # thread only records it); one report per name per this window
    _PINNED_REPORT_S = 900.0
    # a well-known name has TWO authentic addresses for days, so a claim
    # that Windows overrode it needs two independent secure answers - three
    # chances for a geo-DNS rotation to show disagreeing edges is too many
    _PINNED_MIN_QUERIES = 2
    _PINNED_QUERY_WINDOW_S = 60.0

    def _check_pinned_names(self):
        """Windows answered a public name differently than secure DNS did.

        The hosts file (and an MDM/AV block listing) is admin-owned and
        invisible to HookIP, yet Windows answers a pinned name before any
        DNS server - the whole proxy works, one site does not. The resolver
        records the OS answer for public names; here - on the UI thread,
        where logging belongs - a label is resolved FRESH over secure DNS
        and compared. Two independent answers are required first, so a CDN
        rotation or a geo answer is never reported as a 'pin'."""
        try:
            pend = getattr(self, "_pinned_pending", None)
            res = getattr(self.proxy, "resolver", None)
            # AN EMPTY QUEUE IS NOTHING TO DO. The resolver's map is a
            # hand-off: it is emptied right here so the worker can drop the
            # next name in without a lock. Reading it back into `pending`
            # is what makes the hand-off complete - this used to mirror it
            # into self._pinned_pending and then iterate the STALE local
            # (still None), so the names were skipped on the very tick they
            # arrived, and the stranded copy was only consumed a tick where
            # newer names happened to be waiting. A hosts-file pin could
            # therefore be recorded and never reported: one site silently
            # answered by the OS while the proxy worked for everything else.
            _new = None
            if res is not None:
                _new = getattr(res, "_pinned_ips", None)
                if _new:
                    try:
                        res._pinned_ips = {}
                    except AttributeError:
                        pass
            # ...BUT A NAME ALREADY WAITING IS NOT "A NEW CHECK". The
            # rate limit exists to stop THIS check from running its two
            # verifications on every tick; it must not park a name that a
            # previous tick could not look at, which is what "a pin is
            # reported up to 20 s late (or never)" looked like. Read the
            # carried-over backlog BEFORE folding the new names in.
            _carried = bool(pend)
            if _new:
                pend = {**(pend or {}), **dict(_new)}
                self._pinned_pending = pend
            if not pend:
                return
            now = time.monotonic()
            if not _carried and now - getattr(
                    self, "_pinned_check_at", 0.0) < 20.0:
                return
            self._pinned_check_at = now
            sent = getattr(self, "_pinned_reported", None)
            if sent is None:
                sent = self._pinned_reported = {}
            _checked = []
            for host, (_ts, sys_ips) in list(pend.items())[:2]:
                _checked.append(host)
                if now - sent.get(host, 0.0) < self._PINNED_REPORT_S:
                    continue
                sent[host] = now
                threading.Thread(
                    target=self._pinned_verify, args=(host, list(sys_ips)),
                    daemon=True, name="hookip-pinned").start()
            # CONSUMED, NOT RE-CONSUMED: keep only what this tick did not
            # look at, so a name cannot be verified again on every pass.
            self._pinned_pending = {h: v for h, v in pend.items()
                                    if h not in _checked}
        except Exception:      # noqa: BLE001 - a check never breaks a tick
            return

    def _pinned_verify(self, host, sys_ips):
        """Worker: is Windows' answer for `host` really a local override?"""
        try:
            import time as _time
            # the PUBLIC plaintext servers are the independent second
            # opinion HERE: a hosts pin is an OS-local decision, so the
            # private answer "the LAN resolver" was trusted for is the very
            # one on trial - and a pin blocks nothing on port 53
            from .doh import _plain_public_answer
            seen = []
            for _ in range(self._PINNED_MIN_QUERIES):
                _ips = _plain_public_answer(host)
                if _ips and tuple(sorted(_ips)) != tuple(sorted(sys_ips)):
                    seen.append(sorted(_ips))
                _time.sleep(0.2)
            if not seen:
                return          # agreeing answers: not a pin
            self._ui_queue.put(("pinned", (host, list(sys_ips), seen[-1])))
        except Exception:      # noqa: BLE001 - diagnostics only
            pass

    def _on_pinned_name(self, host, sys_ips, dns_ips):
        """The OS answered `host` with an address no DNS server returns."""
        try:
            self.log.warn(
                f"{host} is answered by WINDOWS with {', '.join(sys_ips[:2])}, "
                f"but DNS says {', '.join(dns_ips[:2])} - the hosts file "
                "(C:\\Windows\\System32\\drivers\\etc\\hosts) or a managed "
                "MDM/antivirus block listing pins this name BEFORE HookIP "
                "sees it, so the proxy cannot help for it. That file needs "
                "an administrator to change; 'Exclude this site' or a "
                "different network is the no-admin way out. Other sites are "
                "unaffected.")
        except Exception:      # noqa: BLE001 - logging only
            pass

    def _diag_admin_limits(self):
        """What can NOT be fixed from a standard user account — measured.

        Each row is read-only evidence about THIS machine, so the report
        cannot blame HookIP for what a filter or a policy owns: the
        interfaces' DNS (HKLM), a Name Resolution Policy Table rule, the
        machine-wide WinHTTP proxy, Windows Firewall rules and the hosts
        file are all admin-owned. HookIP still works around most of them
        (secure DNS, its own resolution) — the users that remain in the
        way are named, with the exact thing only an administrator can
        change."""
        rows = [
            ("Hosts file (C:\\Windows\\System32\\drivers\\etc\\hosts)",
             "admin-owned", "a name pinned there is answered by Windows "
             "before any DNS server; HookIP cannot read or change it — it "
             "reports the mismatch when it sees one"),
            ("Per-interface DNS servers (HKLM)", "admin-owned for policy",
             "a managed/MDM device sets them machine-wide; HookIP never "
             "writes them, it resolves over secure DNS instead"),
            ("Machine-wide WinHTTP proxy (services, updaters)",
             "admin-owned", "`netsh winhttp set proxy` needs an "
             "administrator; HookIP only reports that such a proxy exists"),
            ("Windows Firewall rules", "admin-owned",
             "a rule blocking a port or a program cannot be changed here; "
             "HookIP names the port when Windows refuses a socket (10013)"),
        ]
        # AN ON-PATH FILTER IS NOT THIS MACHINE'S SETTING: when the plain
        # answers themselves are rewritten, no local change can help and
        # HookIP says so instead of sending the user to a settings page.
        _res = getattr(self.proxy, "resolver", None) if self.proxy else None
        if _res is not None and getattr(_res, "_network_intercepted", False):
            rows.insert(0, ("Network-level DNS interception",
                            "outside a standard account",
                            "this network's plaintext answers were block "
                            "pages; only secure DNS reaches past it, and a "
                            "name the filter refuses stays refused"))
        for name, status, detail in rows:
            self._diag_result(name, status, detail, "info")

    def _warn_filter_dns(self):
        """One clear notice when this device is CONFIGURED for a filter.

        A school/corporate DNS filter (Cisco Umbrella/OpenDNS, NextDNS,
        ControlD, GoGuardian, Lightspeed, ...) is invisible until a blocked
        site refuses to connect. The notice names the filter this machine is
        set up for and says honestly what HookIP can and cannot do about it
        - a filter that owns the device's own resolver or policy cannot be
        bypassed from a standard account, and pretending otherwise is how a
        'HookIP broke my internet' report gets born.
        """
        try:
            # EXPLICIT BINDING, not `self._filter_dns_env()`: the app object
            # in a duck-typed/test context does not carry the whole method
            # set, and the "best effort" except below then swallowed the
            # AttributeError and reported NO filter for a device that had one.
            found, product, rules, sys_doh = App._filter_dns_env(self) \
                if not hasattr(type(self), "_filter_dns_env") \
                else self._filter_dns_env()
        except Exception as exc:   # noqa: BLE001 - detection is best-effort
            try:
                self.log.debug("Filter detection failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:      # noqa: BLE001
                pass
            return
        if not (found or product or rules or sys_doh):
            return
        # A NEW signal on the SAME network (a policy pushed mid-session) is
        # worth one more line; an unchanged network stays quiet.
        _sig = (product, tuple(found), tuple(rules), sys_doh)
        if getattr(self, "_filter_dns_warned", False) \
                and _sig == getattr(self, "_filter_dns_sig", None):
            return
        self._filter_dns_warned = True
        self._filter_dns_sig = _sig
        _who = product or ("Cisco Umbrella/OpenDNS" if found else "")
        _parts = []
        if _who:
            _parts.append(f"{_who}"
                          + (f" on {', '.join(found[:2])}" if found else ""))
        if rules:
            _parts.append(f"{len(rules)} Windows DNS policy rule(s) (NRPT) "
                          "send chosen names to servers HookIP does not see")
        if sys_doh:
            _parts.append("Windows' own DNS-over-HTTPS policy is set")
        try:
            self.log.warn(
                "Filtering DNS detected: " + "; ".join(_parts)
                + ". Secure DNS (Settings) bypasses a plain resolver "
                "answer; a name the FILTER itself answers for, or a policy "
                "that redirects the OS resolver, cannot be bypassed from a "
                "standard user account. If a site stays blocked, right-click "
                "its Activity-log line and choose 'Exclude this site (goes "
                "direct)' - Diagnostics names exactly what is in the way.")
        except Exception:      # noqa: BLE001
            pass

    def _vpn_owns_now(self):
        """ONE definition of 'a connected VPN owns the proxy settings'.

        The fast guard, the 15 s network watcher and the repair
        confirmation all need the same verdict. The watcher did NOT ask,
        so a VPN client that rewrites WinINET made the 15 s loop queue a
        reapply every tick: the repair budget burned out and HookIP
        finally logged 'Another program keeps changing the system proxy'
        while the VPN was working exactly as intended.
        """
        vpn = getattr(self, "_last_vpn_state", None) or {}
        try:
            return bool(vpn.get("connected")) \
                and vpn.get("kind") not in ("tailscale", None) \
                and vpn.get("mode") != "off"
        except AttributeError:      # a fake/partial state in tests
            return False

    # ---- EVENT-DRIVEN TAMPER WATCH (hover: hookip/regwire.py) ----------
    def _start_reg_watch(self):
        """Arm the OS change-notification watch on the WinINET key.

        The tick guard can only see a tamper that is still present when it
        runs, and needs two bad ticks (~1 s); a change reverted inside that
        window was never observed. This watch is signalled BY THE KERNEL at
        the moment of the write, so a transient flip is caught and timed.
        Idempotent and never raises - a watch that cannot arm must not
        stop the proxy (the tick guard still covers the persistent case)."""
        # ENGAGED, NOT "RUNNING". `self.running` is only set in the LAST
        # start stage (_start_stage_finish), and this method is CALLED in
        # stage 2 - right after the registry started pointing at HookIP.
        # Gating on `running` therefore skipped arming on every first
        # Start, leaving the window where a policy/VPN tool rewrites the
        # key with no kernel watch and no catch-up read. What this watch
        # protects is the registry entry, so that is what it tests.
        if not (getattr(self, "_proxy_engaged", False)
                or getattr(self, "running", False)):
            return
        try:
            from . import regwire
        except Exception:              # noqa: BLE001 - optional accelerator
            return
        w = getattr(self, "_reg_watch", None)
        if w is None:
            w = regwire.ProxyKeyWatch(self._on_proxy_key_changed, self.log)
            self._reg_watch = w
        if getattr(self, "_reg_burst", None) is None:
            # the single owner of "was this change ours?" - shared by the
            # caller that writes the key and by this watcher
            self._reg_burst = regwire.ChangeBurst()
        try:
            w.start()
        except Exception as exc:       # noqa: BLE001 - watch is best-effort
            try:
                self.log.debug(f"proxy key watch not armed: {exc}")
            except Exception:          # noqa: BLE001
                pass
            return
        # CATCH-UP FOR THE ARMING GAP: a write made before the kernel
        # notification was registered is never signalled. HookIP applies
        # the proxy immediately before this, so check the state once the
        # watch is really live - the same classification the watch runs.
        if w.wait_armed(1.0):
            try:
                self._on_proxy_key_changed()
            except Exception:          # noqa: BLE001 - never on Start path
                pass

    def _stop_reg_watch(self):
        w = getattr(self, "_reg_watch", None)
        if w is None:
            return
        try:
            w.stop()
        except Exception:              # noqa: BLE001 - shutdown path
            pass

    def _note_own_proxy_write(self):
        """Call immediately BEFORE HookIP writes the proxy key.

        The watch is signalled for our own apply too; without this every
        Start/re-apply would look like an external change and fight
        itself. Never raises (it sits on the Start path)."""
        cb = getattr(self, "_reg_burst", None)
        if cb is not None:
            try:
                cb.note_own_write()
            except Exception:          # noqa: BLE001
                pass

    def _on_proxy_key_changed(self):
        """WATCHER THREAD: the proxy key changed. Cheap, thread-safe only.

        Records the moment and reads the key ONCE to classify it: a change
        that already disagrees with what HookIP applied is a tamper and
        wakes the UI to repair; a change that is merely a re-write of our
        own values is dropped. Tk is never touched here."""
        if not getattr(self, "running", False):
            return
        try:
            cb = getattr(self, "_reg_burst", None)
            when, _n = (self._reg_watch.last_change()
                        if self._reg_watch is not None else (None, 0))
            if cb is not None and when is not None and cb.is_ours(when):
                return                 # our own apply, not a stranger
            cur = winproxy.read_current()
            reason = self._proxy_tamper_reason(cur)
            port = (getattr(self, "_live_port", None)
                    or getattr(getattr(self, "cfg", None), "port", 0))
            ours = winproxy._is_ours(cur, port,
                                     getattr(self, "pac_token", "") or "")
            if ours and not reason:
                return                 # a format re-write; nothing to do
            # COALESCE: a tool that flips the value repeatedly (or Windows
            # writing several values at once) must not turn into a repair
            # storm - each queued repair re-applies the proxy. One event
            # per _REG_SETTLE_S; the repair path keeps its own 3-per-10-min
            # budget on top of this.
            now_evt = time.time()
            if now_evt - getattr(self, "_reg_last_evt", 0.0) < 1.0:
                self._reg_pending_evt = True
                return
            self._reg_last_evt = now_evt
            self._reg_seen = getattr(self, "_reg_seen", 0) + 1
            self._reg_seen_at = when or now_evt
            self._ui_queue.put(("reapply_drift", (reason,)))
        except Exception:              # noqa: BLE001 - a watcher never dies
            pass

    _LISTENER_TTL_S = 3.0

    def _guard_listener_up(self):
        """True while HookIP's OWN proxy port is really listening.

        The "bypassed" pill and the repair loop both assume the traffic is
        being taken around a RUNNING proxy. Without a listener nothing is
        bypassed: the session is starting, stopping or already gave the
        settings back. Cached for _LISTENER_TTL_S because the guard runs
        every dashboard tick while the check itself is a TCP-table read
        (winproxy.proxy_port_listening opens no connection, but there is
        still no reason to ask it 25 times a second)."""
        now = time.monotonic()
        seen_at, verdict = getattr(self, "_listener_cache", (0.0, None))
        if verdict is not None and now - seen_at < App._LISTENER_TTL_S:
            return verdict
        try:
            up = bool(winproxy.proxy_port_listening(
                getattr(self, "_live_port", None) or self.cfg.port))
        except (AttributeError, OSError, TypeError):
            return True          # unknown: never invent "not bypassed"
        self._listener_cache = (now, up)
        return up

    def _system_proxy_guards(self):
        """DESYNC WATCH (crash-safety mirror) + silent-bypass guards, run
        every dashboard tick while HookIP is running (each read is ~us).
        A watchdog-forced restore, another tool changing the setting, or a
        group-policy refresh silently takes HookIP OUT of the path — the
        UI would keep saying 'running' while traffic flows around it.
        All warnings share one 5-minute throttle (_desync_warn_at).
        Never raises (callers wrap it anyway; it must never break a tick).
        """
        if not getattr(self, "running", False):
            return          # stopped: the proxy is SUPPOSED to be off
        cfg = self.cfg
        try:
            cur = winproxy.read_current()
        except OSError:
            cur = None
        now_ts = time.time()
        ours_now = None
        tamper_now = False
        # A CONNECTED FULL-TUNNEL VPN OWNS THE NETWORK. Several clients
        # (WARP in some modes, corporate VPN clients) rewrite the WinINET
        # settings themselves, so HookIP sees "not ours" every tick and
        # re-applies forever - the proxy flaps and every site is
        # interrupted or refused. The traffic is already encrypted by the
        # tunnel, so HookIP is not being "bypassed" either: both the
        # repair AND the bypass pill are wrong while that VPN is up.
        _vpn = getattr(self, "_last_vpn_state", None) or {}
        _vpn_owns = bool(getattr(self, "_vpn_owns_now", lambda: False)())
        if cur is not None:
            ours_now = winproxy._is_ours(
                cur, getattr(self, "_live_port", None) or cfg.port,
                self.pac_token)
            try:
                _tr = self._proxy_tamper_reason(cur)
                # a missing restore.cmd is not a proxy bypass
                tamper_now = bool(_tr and _tr != self._RESTORE_CMD_REASON)
            except Exception:          # noqa: BLE001 — guard never breaks
                tamper_now = False
            if ours_now and not tamper_now:
                self._bypass_seen = 0
                self._vpn_proxy_note_at = 0.0
                try:
                    self._set_bypass_state(False)
                except AttributeError:   # fake/headless test app
                    pass
            elif _vpn_owns:
                # EXPECTED, not a bypass: the tunnel client owns the proxy
                # settings. Do not repair (that is the flapping), do not
                # cry "bypassed" (the tunnel protects the traffic).
                self._bypass_seen = 0
                try:
                    self._set_bypass_state(False)
                except AttributeError:
                    pass
                if now_ts - getattr(self, "_vpn_proxy_note_at", 0) > 600:
                    self._vpn_proxy_note_at = now_ts
                    self.log.info(
                        f"{_vpn.get('name') or 'the VPN'} owns the system "
                        "proxy setting while it is connected - HookIP "
                        "leaves it alone (the tunnel already encrypts this "
                        "traffic). Normal guard resumes when the VPN "
                        "disconnects.")
            else:
                # A BYPASS IS ONLY A BYPASS IF SOMETHING IS BEING BYPASSED.
                # The proxy must be RUNNING a listener for traffic to go
                # around it: a stopped/aborted session whose registry entry
                # was already put back leaves `ours_now` False on every
                # tick, which used to raise the amber pill on a machine
                # with no proxy at all. Worse, the repair goes
                # ours -> not-ours -> (restore) -> left alone, so the SAME
                # debounce counter kept a stale True latched after the
                # setting was fixed, and the pill could not return to
                # Running.
                # Duck-typed stand-ins (tests bind this method onto a
                # SimpleNamespace) have no helper: treat the listener as
                # unknown, which keeps the OLD behavior for them.
                try:
                    _listener = self._guard_listener_up()
                except AttributeError:
                    _listener = True
                if not _listener:
                    self._bypass_seen = 0
                    try:
                        self._set_bypass_state(False)
                    except AttributeError:   # fake/headless test app
                        pass
                else:
                    # debounce: HookIP itself re-applies every minute, so a
                    # single tick during that window is not a bypass
                    self._bypass_seen = getattr(self, "_bypass_seen", 0) + 1
                    if self._bypass_seen >= 2:
                        try:
                            self._set_bypass_state(True)
                        except AttributeError:
                            pass
        # THE REGISTRY CANNOT TELL WHO IS LISTENING: a tool that kills our
        # listener and starts its own on the same port leaves every value
        # exactly as HookIP wrote it, so all the checks above still say
        # 'running, protected' while traffic flows through the impostor.
        # Ask the listener for this session's token instead - one local
        # round trip every _IDENTITY_EVERY seconds, and only while the
        # registry still looks ours (a tampered registry is already caught
        # above and repaired; probing then would blame the wrong thing).
        if (ours_now is True and not tamper_now and not _vpn_owns
                and cfg.proxy_mode in ("manual", "both")
                # only a session that really owns a proxy object has an
                # identity to prove; a duck-typed/headless app has none and
                # must not be told "nothing is listening"
                and getattr(self, "proxy", None) is not None
                and now_ts - getattr(self, "_identity_at", 0)
                > App._IDENTITY_EVERY):
            self._identity_at = now_ts
            try:
                who = winproxy.proxy_identity(
                    getattr(self, "_live_port", None) or cfg.port,
                    self.pac_token)
            except Exception:          # noqa: BLE001 - never break a tick
                who = "ours"
            if who == "foreign":
                # DEBOUNCE on the same two-tick rule as the value checks:
                # a connect that lands mid-restart must not cry impersonation
                self._ident_seen = getattr(self, "_ident_seen", 0) + 1
                if self._ident_seen >= 2:
                    if now_ts - getattr(self, "_ident_warn_at", 0) > 300:
                        self._ident_warn_at = now_ts
                        self.log.error(
                            "ANTI-TAMPER: the program listening on "
                            f"127.0.0.1:{getattr(self, '_live_port', None) or cfg.port}"
                            " is NOT HookIP - something replaced the "
                            "listener while HookIP is running, so traffic "
                            "is going through that program instead. HookIP "
                            "cannot remove it (that needs administrator "
                            "rights); press \u23f9 Stop, change the port in "
                            "Settings, then \u25b6 Start again - the next "
                            "session binds a free port and the impostor is "
                            "left with nothing to intercept.")
                    try:
                        self._set_bypass_state(True)
                    except AttributeError:     # fake/headless test app
                        pass
            elif who == "none":
                # the listener is gone but the accept-death hook already
                # owns that path (it restores the internet); just stop
                # claiming the port is ours
                self._ident_seen = 0
                if now_ts - getattr(self, "_ident_warn_at", 0) > 300:
                    self._ident_warn_at = now_ts
                    self.log.warn(
                        "Nothing is listening on HookIP's port any more - "
                        "the listener stopped and the crash hook is "
                        "restoring your internet. If HookIP still shows "
                        "Running, press \u23f9 Stop, then \u25b6 Start.")
            else:
                self._ident_seen = 0
        # AUTO-DETECT (WPAD) OUTRANKS OUR MANUAL PROXY: a policy client or
        # "set a proxy automatically" tool can turn it back on while HookIP
        # runs, and then Windows uses WPAD instead of 127.0.0.1 even though
        # ProxyEnable is still 1 - every app appears to bypass HookIP
        # while the registry still looks perfect. This is a DIAGNOSTIC,
        # never a silent change: AutoDetect is the user's own setting, and
        # HookIP never edits a value it did not write.
        try:
            _acu_now = str((cur or {}).get("AutoConfigURL") or "")
            _ours_pac = winproxy.pac_url_is_ours(
                _acu_now, getattr(self, "_live_port", None) or self.cfg.port,
                self.pac_token)
            if (bool(self.running) and not _ours_pac
                    and winproxy.wpad_would_bypass(cur)
                    and now_ts - getattr(self, "_wpad_warn_at", 0) > 300):
                self._wpad_warn_at = now_ts
                self.log.warn(
                    "Windows proxy auto-detection (WPAD) is ON, and it "
                    "outranks HookIP's system proxy: apps that follow the "
                    "system setting may go direct. Turn off \"Automatically "
                    "detect settings\" in Settings > Network & Internet > "
                    "Proxy if that is not intended.")
        except Exception:      # noqa: BLE001 - a diagnostic must never break
            pass
        foreign_pac_now = False
        if cur is not None and cfg.proxy_mode in ("manual", "both"):
            _ac = str(cur.get("AutoConfigURL") or "")
            # EXACT URL: a token-bearing remote PAC is a FOREIGN PAC (the
            # old substring test called it ours, so no drift was queued).
            foreign_pac_now = bool(_ac) and not winproxy.pac_url_is_ours(
                _ac, getattr(self, "_live_port", None) or cfg.port,
                self.pac_token)
        # HOOKIP MUST WIN, NOT JUST WARN: the 60 s network watcher was the
        # only repair path, so Windows/a policy tool could outrank HookIP
        # (ProxyEnable OFF, a foreign PAC, a rewritten override) for up to
        # a minute. The fast guard confirms a persistent drift on two
        # ticks (1 s) and queues the same repair; the 300 ms debounce in
        # _confirm_proxy_drift still absorbs a tool writing mid-change.
        _drift_needed = bool(cur is not None and not _vpn_owns and (
            ours_now is False or tamper_now or foreign_pac_now))
        if cur is not None:
            if _drift_needed:
                if foreign_pac_now:
                    # the earlier block only counted _is_ours failures.
                    # COUNT ONCE PER TICK: incrementing here AND above
                    # reached the "two ticks" threshold in a SINGLE tick,
                    # so the repair fired immediately - exactly the
                    # flapping this debounce exists to prevent.
                    self._bypass_seen = max(
                        getattr(self, "_bypass_seen", 0), 1)
                if (self._bypass_seen >= 2
                        and not getattr(self, "_drift_queued", False)):
                    self._drift_queued = True
                    self._ui_queue.put((
                        "reapply_drift",
                        ("a foreign PAC script (AutoConfigURL) outranks the "
                         "manual proxy" if foreign_pac_now else None,)))
            else:
                self._drift_queued = False
        # ...and NOT while a connected tunnel owns the setting: warning
        # "traffic is briefly bypassing HookIP" about a VPN's own proxy is
        # a false alarm (and the tunnel already encrypts that traffic).
        if ours_now is False and not foreign_pac_now and not _vpn_owns:
            if now_ts - getattr(self, "_desync_warn_at", 0) > 300:
                self._desync_warn_at = now_ts
                # the network-watch loop AUTO-REPAIRS this exact condition
                # (reapply_drift, 60-s cadence) since the sleep/resume fix —
                # the old message ordered manual stop/start the repair was
                # about to make unnecessary
                self.log.warn(
                    "System proxy no longer points at HookIP "
                    "(changed externally or restored by crash "
                    "protection) — traffic is briefly bypassing HookIP. "
                    "HookIP re-applies it automatically within a minute "
                    "(watch for the confirmation); if it does not, "
                    "press ⏹ Stop, then ▶ Start.")
        # silent-bypass guards:
        #
        # 1. A FOREIGN PAC URL outranks the manual proxy: another tool (or
        #    a policy refresh) setting AutoConfigURL while HookIP runs in
        #    manual mode re-routes everything and the _is_ours check above
        #    stays quiet (ProxyServer is still ours) — exactly the
        #    'running but bypassed' lie.
        # 2. The WPAD auto-detect flag can be re-enabled by an external
        #    service mid-session; in manual mode a network-published
        #    proxy would then win. Re-clear it (the backup holds the
        #    original) and warn throttled.
        # 3. CLI-tool env entries can be overwritten by another tool while
        #    running; when routing is ON, re-assert HookIP's values (or
        #    honestly warn when another tool's value blocks it).
        if cur is not None and cfg.proxy_mode in ("manual", "both"):
            # BOTH mode sets a PAC too; a foreign one outranks the manual
            # proxy there exactly as it does in manual mode
            ac = str(cur.get("AutoConfigURL") or "")
            if foreign_pac_now and now_ts - getattr(
                    self, "_pac_warn_at", 0) > 300:
                self._pac_warn_at = now_ts
                self.log.warn(
                    "Another tool set a PAC script (AutoConfigURL: "
                    + winproxy.mask_proxy(ac) + ") — a PAC outranks the "
                    "manual proxy, so traffic is bypassing HookIP. "
                    "HookIP re-applies its settings within a minute "
                    "(watch for the confirmation); if the PAC keeps "
                    "returning, press ⏹ Stop, then ▶ Start.")
            # CLEAR EVERY TICK, WARN THROTTLED: the old condition put the
            # clear INSIDE the 5-minute warning throttle, so a second
            # WPAD re-enable within that window was left ON and Windows
            # could pick a network proxy over HookIP until the throttle
            # expired. The bit is cheap to clear; only the message is
            # rate-limited.
            if winproxy.read_wpad_detect():
                winproxy.clear_wpad_bit()
                if now_ts - getattr(self, "_wpad_warn_at", 0) > 300:
                    self._wpad_warn_at = now_ts
                    self.log.warn(
                        "Windows WPAD auto-detect was re-enabled externally "
                        "— cleared again (a network-published proxy would "
                        "otherwise bypass HookIP's manual proxy).")
        # THE REGISTRY GUARDS ABOVE COST MICROSECONDS; THIS ONE DOES NOT
        # (three registry reads, an env.json record read and sometimes a
        # full re-assert write). It ran on EVERY dashboard tick - 2-4x/s -
        # for a condition only another tool can change. One pass every 5 s,
        # never right after the previous one.
        if (getattr(cfg, "env_proxy", False)
                and now_ts - getattr(self, "_env_guard_at", 0) > 5.0):
            self._env_guard_at = now_ts
            try:
                env = winproxy._read_env_values()
                rec = winproxy._env_record()
                absent, foreign, stale = [], [], []
                _sb = winproxy.env_system_bypass()
                for n in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                    v = env.get(n, "")
                    if winproxy._is_our_env_value(
                            n, v, port=cfg.port, recorded=rec,
                            # the rule the writer used: on a restricted
                            # network the user's exclusions are NOT in
                            # NO_PROXY, so comparing against them would
                            # call HookIP's own value "foreign"
                            excluded=_cli_env_excluded(cfg),
                            extra=_sb):
                        continue                   # ours, correct port
                    if n != "NO_PROXY" and winproxy.looks_like_hookip_pointer(
                            v, cfg.port):
                        # OUR OWN LEFTOVER (an older port, or a value written
                        # by a session whose record was lost). Calling it
                        # "another tool" was a false claim AND it meant a
                        # pointer HookIP itself wrote was never repaired.
                        stale.append(f"{n}={v}")
                    elif v:
                        # a REPLACED NO_PROXY that routes everything
                        # around HookIP ('*') is a silent CLI-tool bypass;
                        # other lists (additions) are harmless additions
                        if n == "NO_PROXY" and "*" not in [
                                x.strip() for x in v.lower().split(",")]:
                            continue
                        foreign.append(f"{n}={v}")
                    else:
                        absent.append(n)
                # its OWN throttle key: the old code shared
                # _desync_warn_at with the WPAD-desync warn — a WPAD event
                # could eat the env warning (or vice versa) for a whole
                # 5-minute window, silencing one signal because the OTHER
                # one fired first
                if stale and now_ts - getattr(
                        self, "_env_stale_at", 0) > 300:
                    # SELF-REPAIR: a stale pointer at a dead port is worse
                    # than none - every CLI tool that honours it fails.
                    if not _cli_env_excluded(cfg):
                        # restricted network: the very same rule the tunnel
                        # and the system bypass apply (no user NO_PROXY)
                        ok, detail = winproxy.set_user_env_proxy(
                            cfg.port, excluded=None,
                            system_bypass=winproxy.env_system_bypass())
                    else:
                        ok, detail = winproxy.set_user_env_proxy(
                            cfg.port, excluded=_cli_env_excluded(cfg),
                            system_bypass=_sb)
                    if ok:
                        self._env_stale_at = now_ts
                        self.log.info(
                            "CLI-tool env pointed at a dead HookIP port ("
                            + ", ".join(stale) + ") — repointed at "
                            f"{cfg.port}.")
                if foreign and now_ts - getattr(
                        self, "_env_warn_at", 0) > 300:
                    self._env_warn_at = now_ts
                    self.log.warn(
                        "Another tool set its own "
                        + ", ".join(foreign) + " — CLI-tool routing leaves "
                        "those values alone (HookIP never overwrites "
                        "another tool's values); the variables it CAN own "
                        "are still routed.")
                elif absent and not stale and now_ts - getattr(
                        self, "_env_warn_at", 0) > 300:
                    ok, detail = winproxy.set_user_env_proxy(
                        cfg.port, excluded=_cli_env_excluded(cfg),
                        system_bypass=(_sb if _cli_env_excluded(cfg)
                                       else winproxy.env_system_bypass()))
                    if ok:
                        self._env_warn_at = now_ts
                        self.log.warn(
                            "CLI-tool env entries vanished (cleared "
                            "externally) — re-asserted: " + detail)
            except Exception:                  # noqa: BLE001 — guard must never break the tick
                pass

    def _handle_backup_error(self, exc):
        """A FAILED BACKUP must not leave a half-started proxy: the
        apply_* calls abort BEFORE any registry write, so nothing was
        changed — stop the proxy and leave the user's settings exactly
        as they were. running stays False."""
        self.log.error(
            "Could not save your original proxy settings, HookIP was "
            f"not started; nothing was changed ({exc})")
        notify.notify(
            "HookIP — not started",
            "Your proxy settings could not be backed up, so HookIP "
            "did not start. Nothing was changed — try freeing disk "
            "space or restarting.", timeout_s=15)
        try:
            if self.proxy:
                self.proxy.stop()
        except Exception:
            pass
        self.proxy = None

    # fight-with-another-tool brake: a foreign program that legitimately
    # (re)writes the proxy settings every minute (a VPN client, a policy
    # agent) used to be 'repaired' every 60 s forever — warn spam plus a
    # watchdog re-arm each time, and HookIP and that tool fighting
    _DRIFT_REPAIR_WINDOW = 600.0      # seconds
    _DRIFT_REPAIR_MAX = 3             # repairs per window before pausing
    # identity probe cadence: the longest gap allowed between two "is the
    # program on our port really HookIP?" checks. It used to be one flat
    # 20 s TIMER, which gave a tamper a guaranteed blind window: kill the
    # listener right after a probe and the banner was up to 20 s late.
    # The probe now rides the existing dashboard ticks (each is one
    # localhost round trip of a few hundred us, and only while the
    # registry still looks ours), so a shorter window costs almost
    # nothing and the impostor is named within ~1 s.
    _IDENTITY_EVERY = 1.0
    _RESTORE_CMD_REASON = "the crash-restore script (restore.cmd) was deleted"

    def _confirm_proxy_drift(self, reason=None):
        """Main-thread confirmation before the anti-tamper warning/repair.

        The 15 s watcher can catch another proxy/VPN tool MID-WRITE: a
        transient ProxyEnable=0 followed by its own restore used to raise
        a scary ANTI-TAMPER warning and re-apply HookIP against a setting
        that was already correct again. Re-read after a short settle and
        drop the event when the registry now matches what HookIP applied.
        """
        if not (self.running and self.proxy):
            return
        if bool(getattr(self, "_vpn_owns_now", lambda: False)()):
            # the tunnel rewrites the setting on purpose: repairing here is
            # the flapping/takeover bug, not a rescue
            return
        if reason == App._RESTORE_CMD_REASON:
            self._repair_proxy_drift(reason)
            return
        try:
            cur = winproxy.read_current()
            live = self._proxy_tamper_reason(cur)
        except Exception:      # noqa: BLE001 — unreadable now; next tick retries
            return
        if not live:
            try:
                self.log.debug(
                    "proxy settings settled back to HookIP before repair "
                    "— transient change ignored")
            except Exception:
                pass
            return
        self._repair_proxy_drift(live)

    def _repair_proxy_drift(self, reason=None):
        """MAIN thread (via _pump_ui): the system proxy stopped pointing
        at HookIP while the proxy is running — the classic case is the
        sleep/resume watchdog restore (modern standby consumed the
        watchdog's wait timeouts; the fix makes the watchdog
        suspension-aware, but any other taker — a policy push, another
        tool — must heal the same way). The watchdog's restore wrote the
        user's ORIGINAL settings and deleted the backup + RunOnce entry:
        re-apply goes through the FULL Start sequence (backup first, then
        the proxy, RunOnce, fresh watchdog twins), so crash protection is
        whole again instead of silently gone for the session.

        A foreign tamper while the backup STILL EXISTS (ProxyEnable flip,
        ProxyOverride rewrite) keeps the healthy watchdog twins: only a
        consumed backup needs a fresh pair. A deleted restore.cmd is
        rebuilt from the encrypted backup (it never touches the proxy)."""
        if not (self.running and self.proxy):
            return                      # stopped while the tick queued
        if reason == App._RESTORE_CMD_REASON:
            # A missing recovery script is NOT the system proxy being
            # taken away. Security/cleanup tools delete restore.cmd
            # repeatedly (a .cmd that writes the registry looks like
            # malware); each rebuild used to count as proxy tamper and
            # produced the scary ANTI-TAMPER line + the fight brake. Keep
            # a separate, small rebuild budget and stop touching the disk
            # after two attempts in 10 minutes — the encrypted backup and
            # the watchdog still recover the machine without the script.
            now = time.time()
            recent = [t for t in getattr(self, "_restore_cmd_rebuilds", [])
                      if now - t < 600]
            if len(recent) >= 2:
                if not getattr(self, "_restore_cmd_skip", False):
                    self._restore_cmd_skip = True
                    self.log.warn(
                        "A security/cleanup tool keeps deleting the "
                        "crash-restore script (restore.cmd) - not "
                        "rewriting it again this session; the watchdog "
                        "still restores from the encrypted backup.")
                return
            recent.append(now)
            self._restore_cmd_rebuilds = recent
            if winproxy.rebuild_restore_cmd():
                winproxy.set_runonce()
                self.log.ok("Crash-restore script re-created from the "
                            "encrypted backup - crash protection intact.")
            else:
                self._restore_cmd_skip = True
                self.log.warn(
                    "Could not re-create the crash-restore script "
                    "(restore.cmd) - the watchdog still restores from "
                    "the encrypted backup; not retrying this session.")
            return
        now = time.time()
        recent = [t for t in getattr(self, "_drift_repairs", [])
                  if now - t < App._DRIFT_REPAIR_WINDOW]
        if len(recent) >= App._DRIFT_REPAIR_MAX:
            # something keeps rewriting the settings: stop fighting it
            if (now - getattr(self, "_drift_pause_warn_at", 0)
                    > App._DRIFT_REPAIR_WINDOW):
                self._drift_pause_warn_at = now
                self.log.warn(
                    "Another program keeps changing the system proxy "
                    f"settings ({App._DRIFT_REPAIR_MAX} automatic repairs "
                    "in 10 minutes) — HookIP pauses auto-repair so the two "
                    "do not fight. Turn that tool's proxy feature off, or "
                    "press ⏹ Stop, then ▶ Start.")
            return
        recent.append(now)
        self._drift_repairs = recent
        if reason:
            # named tamper (ProxyEnable flip or ProxyOverride rewrite)
            # instead of the generic drift message
            self.log.warn(
                "ANTI-TAMPER: HookIP's proxy settings were changed while "
                f"running ({reason}) — re-applying them automatically. "
                "If you did not change it, a VPN/proxy/security tool or "
                "Windows may be taking control; after 3 repairs in 10 "
                "minutes HookIP stops fighting and asks you to resolve it.")
        # after a sleep the network may have changed too — the drift
        # repair is the proxy-side only; the netwatch signature tick
        # handles adaptive-state resets on its own cadence
        restricted = bool(str(getattr(self.cfg, "upstream_proxy", "") or
                              "").strip())
        try:
            self._apply_proxy_settings(
                self.cfg, bypass=None if restricted else self.cfg.excluded,
                fresh=False)   # mid-session: never re-snapshot the backup
            winproxy.set_runonce()
            port = self._live_port or self.cfg.port
            ensure_pair = getattr(self.watchdog, "ensure_pair", None)
            if winproxy.has_backup() and callable(ensure_pair):
                # backup intact => the watchdog twins never restored:
                # keep the healthy ones (start() would KILL them first and
                # leave a window with no crash protection)
                ensure_pair()          # respawn a DEAD twin, keep a live one
                live_twins = 0
                try:
                    live_twins = int(self.watchdog.watchers())
                except Exception:      # noqa: BLE001 - diagnostics only
                    # a duck-typed test watchdog cannot be counted: keep the
                    # pair it just confirmed instead of killing it with
                    # start() on a guess
                    live_twins = 2
                if live_twins < 2:
                    # both twins were dead (or the pair was absent) and
                    # ensure_pair() refuses to rebuild from nothing: claiming
                    # 'crash protection kept' here was the lie the user saw
                    self.watchdog.start(port)
                    self.log.ok(
                        "System proxy re-applied — another program changed "
                        "HookIP's settings while it was running. Internet is "
                        "protected again; crash protection re-armed (the "
                        "old watchdog pair was gone).")
                else:
                    self.log.ok(
                        "System proxy re-applied — another program changed "
                        "HookIP's settings while it was running. Internet is "
                        "protected again; crash protection kept.")
            else:
                self.watchdog.start(port)
                self._bypass_seen = 0
                self._set_bypass_state(False)
                self.log.ok(
                    "System proxy re-applied — something took it away "
                    "while HookIP was running (a sleep/resume watchdog "
                    "restore, a policy tool, or manual change). Internet "
                    "is protected again; crash protection re-armed.")
        except winproxy.BackupError as exc:
            self._handle_backup_error(exc)
        except Exception as exc:    # noqa: BLE001 — repair is best-effort
            self.log.warn(f"Could not re-apply the drifted system proxy: "
                          f"{type(exc).__name__}: {exc}")

    def _reapply_system_proxy(self, restricted=True):
        """Re-apply the system proxy after a background detection changed
        the upstream situation. Runs on the MAIN thread (via _pump_ui) —
        a background thread must never touch winreg/Tk; does nothing when
        the proxy was stopped meanwhile.

        restricted=True (the network's own proxy arrived late): re-apply
        WITHOUT bypass entries — DIRECT is blocked there, so user
        exclusions must not be served as DIRECT. restricted=False (the
        network's proxy is GONE and the detected upstream was cleared):
        re-apply WITH the user's bypass list — the normal case; the old
        shared message and the missing bypass list were both wrong for
        this path (exclusions would have stayed tunneled forever)."""
        if not (self.running and self.proxy):
            return                      # stopped while detection ran
        try:
            self._apply_proxy_settings(
                self.cfg, bypass=None if restricted else self.cfg.excluded,
                fresh=False)   # mid-session: never re-snapshot the backup
            if restricted:
                self.log.ok("System proxy re-applied without bypass entries "
                            "— the network's own proxy arrived late.")
            else:
                self.log.ok("System proxy re-applied with your excluded "
                            "domains — the network no longer requires its "
                            "own proxy.")
        except Exception as exc:  # noqa: BLE001 — re-apply is best-effort
            self.log.warn(f"Could not re-apply the system proxy: "
                          f"{type(exc).__name__}: {exc}")

    def _purge_logs_loop(self):
        """Age-based session-log retention while HookIP keeps running:
        the startup purge alone let a multi-day session keep files past
        the window until the next launch. The CURRENT session file is
        never deleted; failures are silent by design."""
        try:
            days = int(getattr(self.cfg, "log_retention_days", 14) or 0)
            if days:
                from . import logutil as _lu
                gone = _lu.purge_old_logs(
                    self._log_dir, days,
                    keep=os.path.basename(getattr(self, "_log_file", "") or ""))
                if gone:
                    self.log.info(f"Log retention: removed {len(gone)} "
                                  f"session log(s) older than {days} days.")
        except Exception: # noqa: BLE001 — retention must never break the UI
            pass
        if not (getattr(self, "_closing", None) and self._closing.is_set()):
            try:
                self.root.after(6 * 60 * 60 * 1000, self._purge_logs_loop)
            except (tk.TclError, RuntimeError):
                pass
    def _cfg_save(self, where=""):
        """cfg.save() with the once-per-session failure warning.

        save() returns True/False and never raises; repeated failures must
        not spam the log. A DETECTED upstream proxy and a fallback-bound
        port are runtime-only: Config resolves them while writing, so this
        helper needs no special case (and must not mutate the live config
        to do it)."""
        # ONE SAVE PATH: the runtime-only fields (fallback port, DETECTED
        # upstream proxy) are resolved inside Config._persist_view, so this
        # helper and the proxy ticker's strategy-memory save cannot
        # disagree about what gets written. The swap dance that used to
        # live here mutated the LIVE config while the file was written -
        # a concurrent reader (a new connection reading cfg.upstream_proxy)
        # could observe the user's value mid-session.
        ok = True
        try:
            ok = self.cfg.save()
        except Exception as exc:  # noqa: BLE001 — defensive
            ok = False
            if not getattr(self.cfg, "last_save_error", None):
                self.cfg.last_save_error = f"{type(exc).__name__}: {exc}"
        if ok is False and not getattr(self, "_save_failed_warned", False):
            self._save_failed_warned = True
            reason = getattr(self.cfg, "last_save_error", "") or "unknown error"
            self.log.warn(f"Settings could not be saved ({where}): {reason}")
        return ok

    def _announce_upstream(self, net_proxy):
        """Log + toast a detected network proxy (credentials masked)."""
        shown = winproxy.mask_proxy(net_proxy)
        self.log.ok(f"This network requires its own proxy ({shown}) — "
                    "HookIP will tunnel through it automatically.")
        notify.notify("HookIP — restricted network detected",
                      f"Your Wi-Fi only allows traffic through its own "
                      f"proxy ({shown}). HookIP now chains through "
                      "it, so sites keep working.", timeout_s=12,
                      expiration_min=60)
        # deliberately NOT reflected into the Settings field: a detected
        # value written there (and persisted by cfg.save) would come back
        # on the next launch at home as if the user had typed it

    # ------------------------------------------------------------------
    def _uninstall(self):
        """Settings → 'Uninstall HookIP': everything the app ever touched,
        removed in ONE safe order. The manual job this replaces took many
        steps and was easy to do halfway — a leftover autostart or RunOnce
        entry kept launching (or pointing at) a deleted file, a leftover
        env variable kept breaking git/curl, and deleting the running exe
        was impossible anyway.

        Order matters: (1) freeze all self-heal loops, (2) stop the proxy
        → the watchdog and the FULL restore chain run (backup → recovery
        script → registry sweep), (3) belt: sweep any HookIP state still
        in the registry, (4) remove autostart / RunOnce / env entries,
        (5) log + toast, (6) spawn a DETACHED waiter that deletes the exe
        and all data AFTER this process exits (a running exe cannot
        delete itself), (7) close WITHOUT saving settings — nothing of a
        removed app should persist."""
        frozen = bool(getattr(sys, "frozen", False))
        exe = os.path.abspath(sys.executable) if frozen else ""
        exe_dir = os.path.dirname(exe) if exe else ""
        portable = bool(exe) and os.path.isfile(
            os.path.join(exe_dir, "HookIP.portable"))
        data_dir = _APP_DIR
        what = ("stop the proxy and restore your original Windows "
                "connection settings, then remove:\n"
                " • the autostart entry, crash-cleanup registration and "
                "CLI-tool env variables\n"
                f" • the program file and all data ({data_dir})")
        if not frozen:
            what = ("stop the proxy and restore your original Windows "
                    "connection settings, then remove the data folder "
                    f"({data_dir}) — you are running from source, so the "
                    "code itself is not touched")
        if not messagebox.askokcancel(APP_NAME, "Uninstall HookIP?\n\nThis "
                                      "will " + what +
                                      "\n\nThis cannot be undone.",
                                      icon="warning"):
            return
        # freeze the self-heal loops FIRST: no dashboard tick may re-arm a
        # watchdog or re-apply the proxy between the steps below
        self._closing.set()
        # the close latch: a session-end broadcast arriving during the
        # removal must not run the normal close path (it would SAVE the
        # settings of the app being deleted and destroy the window twice)
        self._close_done = True
        if self._end_watch:
            try:
                self._end_watch.stop()
            except Exception:
                pass
        if self.running:
            try:
                self.stop_proxy(tell_user=False)   # silent — uninstall speaks
            except Exception as exc:  # noqa: BLE001 — uninstall is best-effort
                self.log.warn(f"Uninstall: stop failed ({exc}) — "
                              "continuing with the removal")
        # Even when the UI says stopped, a stale watchdog twin from an
        # earlier crash can still own the beat/restore events. Stop it
        # BEFORE deleting the backup/data it would race.
        try:
            _wd = getattr(self, "watchdog", None)
            if _wd is not None:
                _wd.stop()
        except Exception as exc:  # noqa: BLE001
            self.log.warn(f"Uninstall: watchdog stop failed ({exc})")
        # BELT: nothing of ours may remain in the registry (a crash before
        # the restore, a degraded-key session, a watchdog mid-restore)
        try:
            cur = winproxy.read_current()
            ours_now = cur is not None and (
                winproxy.looks_like_ours(cur)
                or f"127.0.0.1:{self.cfg.port}" in str(cur.get("ProxyServer") or "")
                or (self.pac_token or "") in str(cur.get("AutoConfigURL") or ""))
            if ours_now:
                winproxy.remove_proxy()
                self.log.ok("Uninstall: stale HookIP proxy settings removed "
                            "— connection is set to direct.")
        except Exception as exc:    # noqa: BLE001
            self.log.warn(f"Uninstall: could not verify the system proxy "
                          f"({exc}) — check Settings if your internet "
                          "behaves oddly after this.")
        try:
            winproxy.set_autostart(False)
        except Exception as exc:    # noqa: BLE001
            self.log.warn(f"Uninstall: autostart entry removal failed ({exc})")
        try:
            winproxy.clear_runonce()
        except Exception as exc:    # noqa: BLE001
            self.log.warn(f"Uninstall: crash-cleanup entry removal failed ({exc})")
        try:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=_cli_env_excluded(self.cfg))
            if cleared:
                self.log.ok(f"Uninstall: CLI-tool env variables removed ({detail}).")
        except Exception as exc:    # noqa: BLE001
            self.log.warn(f"Uninstall: env variable cleanup failed ({exc})")
        self.log.ok(
            "Uninstall: connection settings restored, registrations "
            "removed. HookIP closes now — the program and data files are "
            "deleted right after. Goodbye!")
        try:
            notify.notify(
                "HookIP — uninstalled",
                "Connection settings restored and everything removed. "
                "Thanks for using HookIP!", timeout_s=15)
        except Exception:
            pass
        # DETACHED deletion waiter: waits for THIS process to fully exit,
        # then removes the exe (and its .old), then the data. Portable
        # mode shares the exe's folder with possibly unrelated files —
        # delete only the files HookIP created there, never the folder.
        targets = []
        dir_target = None
        if exe:
            targets += [exe, exe + ".old", exe + ".sha256"]
            targets += [exe + ".new", exe + ".rollback"]
            targets += sorted(glob.glob(exe + ".old-*"))
        if portable:
            for name in ("settings.json", "settings.json.bad",
                         "settings.json.bak", "settings.json.tmp",
                         "proxy_backup.json",
                         "restore.cmd", "env.json", "last_crash.txt",
                         "HookIP.portable", "HookIP.exe.sha256"):
                targets.append(os.path.join(exe_dir, name))
            targets.append(os.path.join(exe_dir, "logs"))
        else:
            dir_target = data_dir
        ps_lines = _uninstall_waiter_lines(targets, dir_target, os.getpid())
        try:
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                 "-ExecutionPolicy", "Bypass", "-Command", ps_lines],
                creationflags=0x08000000)   # CREATE_NO_WINDOW
        except OSError as exc:
            # the waiter failed: say where the leftovers are instead of
            # letting the user assume a clean uninstall
            self.log.warn(
                f"Uninstall: could not start the file-deletion helper ({exc}) "
                f"— delete {exe or 'the program'} and {data_dir} manually.")
            messagebox.showwarning(
                APP_NAME,
                "HookIP is unregistered and stopped, but the file deletion "
                f"helper could not start.\nDelete these manually:\n"
                f"{exe or '(run from source — no exe)'}\n{data_dir}")
        # close WITHOUT saving settings — nothing of a removed app persists
        # (also skips the strategy-memory persist: the data file is about
        # to be deleted anyway)
        try:
            self.log.session_end()
        except Exception:
            pass
        try:
            self.log.close_file()
        except Exception:
            pass
        try:
            self.tray.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            os._exit(0)             # destroy failed (pump race) — still exit

    def stop_proxy(self, tell_user=True):
        if getattr(self, "_starting", False):
            # SHUTDOWN DURING START: phase 2 has not published `running`
            # yet. Drop the latch so the scheduled start aborts instead of
            # engaging the system proxy right after this restore.
            self._start_aborted = True
            self._starting = False
            try:
                self._set_running_ui(False)
            except (tk.TclError, AttributeError):
                pass
            # the "Starting…" picture leaves at once: the user stopped the
            # start, and the staged abort may be a whole block away
            _cancel_loading = getattr(self, "_loading_cancel", None)
            if _cancel_loading is not None:
                _cancel_loading()
            return
        if not self.running:
            return
        _watch_sight(self)          # the guard needs a real user
        # DISARM FIRST: from here on HookIP restores the user's own proxy
        # values on purpose, and every one of those writes is a change the
        # watch would otherwise report as an external tamper. Guarded: a
        # raise here would skip the restore and leave the user offline.
        _disarm = getattr(self, "_stop_reg_watch", None)
        if callable(_disarm):
            _disarm()
        self.running = False
        # the entry is being given back: it is no longer ours to defend
        self._proxy_engaged = False
        proxy = self.proxy
        if proxy:
            # CRASH-SAFETY FIX: a listener failure used to escape this
            # method BEFORE restore_from_file/watchdog cleanup ran — the
            # system proxy stayed engaged and only the crash watchdog could
            # save the user (and a clean exit skipped the log close). The
            # listener is already unreachable; ALWAYS continue to restore.
            try:
                proxy.stop()
            except Exception as exc: # noqa: BLE001 — cleanup must continue
                self.log.error("Proxy stop failed: "
                               f"{type(exc).__name__}: {exc}"
                               " — continuing with the restore")
            finally:
                self.proxy = None
        # BOUND BEFORE THE TRY: the before/after comparison below runs even
        # when this block raises early, and an unbound name there would
        # lose the diff exactly when something went wrong (the case a bug
        # report is about).
        _cur_stop = None
        try:
            # _live_port is deliberately KEPT across Stop: the next Start
            # can then log 'port switched: a → b' for the diagnostics
            self.watchdog.stop()
            # NEVER OVERWRITE A LIVE FOREIGN PROXY: when another program
            # (a VPN client, a policy push, another proxy tool) took the
            # setting over after Start, writing HookIP's snapshot back
            # destroys that configuration - the "everything is rejected"
            # state right after a VPN session. HookIP only restores what
            # it (or a dead HookIP pointer) owns.
            try:
                _cur_stop = winproxy.read_current()
            except OSError:
                _cur_stop = None
            _live_foreign = False
            try:
                if _cur_stop is not None:
                    _live_foreign = winproxy.foreign_proxy_live(
                        _cur_stop,
                        getattr(self, "_live_port", None) or self.cfg.port,
                        self.pac_token)
            except Exception:      # noqa: BLE001 - cosmetic guard
                _live_foreign = False
            if _live_foreign:
                restored = False
                self.log.warn(
                    "Another program owns the system proxy right now (a "
                    "VPN client or a policy) - HookIP left it exactly as "
                    "it is instead of writing its old snapshot over it. "
                    "Your internet keeps using that program's settings.")
            else:
                # clear_runonce comes AFTER the restore attempts: it deletes
                # restore.cmd, so calling it first made the restore_from_cmd
                # fallback below DEAD — the script was always already gone
                restored = winproxy.restore_from_file()
            if not _live_foreign and not restored and winproxy.has_backup():
                # the backup EXISTS but could not be applied (degraded key
                # session): the plaintext recovery script written next to
                # it holds the same original values (credentials stripped).
                # NEVER when a VPN/policy owns the live setting: the script
                # writes HookIP's PRE-SESSION snapshot, so running it here
                # would overwrite the very configuration the branch above
                # promised to leave alone (the "everything is rejected
                # after a VPN session" bug, one level deeper).
                restored = winproxy.restore_from_cmd()
                if restored:
                    self.log.ok("System proxy restored from the recovery "
                                "script — the encrypted backup could not be "
                                "decrypted this session. If your upstream "
                                "proxy needed a password, enter it again.")
            if restored:
                # only NOW is the crash-cleanup entry safe to drop (and
                # with it restore.cmd): a restore succeeded, nothing needs
                # the script anymore
                winproxy.clear_runonce()
                self.log.ok("System proxy restored to previous settings.")
            elif _live_foreign:
                # Nothing was ours to restore: say exactly that instead of
                # falling into the 'Restore failed' path (the old flow also
                # ran restore.cmd here and wrote the pre-session snapshot
                # over the VPN/policy configuration).
                self.log.info(
                    "Stop left the live proxy alone (another program owns "
                    "it). No HookIP settings were written back.")
            else:
                # no (usable) backup (e.g. wiped while running) — clear our
                # own entries by EXACT match (or the self-identifying stale
                # PAC URL): the old '127.0.0.1 in …' heuristic wiped a local
                # Clash/Fiddler/V2Ray config that was never HookIP's
                cur = winproxy.read_current()
                if winproxy._is_ours(cur, self.cfg.port, self.pac_token) or \
                        winproxy.looks_like_ours(cur):
                    # BEFORE wiping to direct: the plaintext recovery
                    # script may still hold the user's REAL originals
                    # (backup lost, script survived) — direct would throw
                    # them away. restored=True on success so the toast
                    # below tells the truth about what was restored.
                    try:
                        if winproxy.restore_from_cmd():
                            restored = True
                            winproxy.clear_runonce()
                            self.log.ok("System proxy restored from the "
                                        "recovery script (the backup was "
                                        "missing). If your upstream proxy "
                                        "needed a password, enter it again.")
                        else:
                            raise OSError("recovery script missing/empty")
                    except OSError:
                        winproxy.remove_proxy()
                        self.log.ok("Proxy backup missing — cleared HookIP proxy settings (direct connection).")
                elif winproxy.has_backup():
                    self.log.error(
                        "Restore failed: the encrypted backup could not be "
                        "decrypted and the recovery script did not apply — "
                        "Windows may still point at HookIP. Restart HookIP "
                        "(usually fixes the key problem) and use 'Restore "
                        "internet', or run " + winproxy.RESTORE_CMD + " manually.")
                else:
                    self.log.warn("No proxy backup found and current proxy is not HookIP's; left untouched.")
        except OSError as exc:
            self.log.error(f"Restore failed: {exc}")
            restored = False
        # WHAT CHANGED, BEFORE AND AFTER: users asking for help could only
        # say "I pressed Restore and something happened". Log the exact
        # registry diff (PAC token masked) and keep it for the Diagnostics
        # report, so a bug report carries the before/after instead of a
        # description of it.
        try:
            _after_vals = winproxy.read_current()
            _changed, _same = winproxy.compare(
                _cur_stop or {}, _after_vals, self.pac_token)
            self._last_restore_compare = {
                "restored": bool(restored),
                "before": winproxy.describe(_cur_stop or {}, self.pac_token),
                "after": winproxy.describe(_after_vals, self.pac_token),
                "changed": _changed, "unchanged": _same}
            if _changed:
                self.log.info(
                    "Proxy settings changed by the restore: "
                    + "; ".join(_changed))
            else:
                self.log.info(
                    "Proxy settings were already at your originals "

                    "(nothing had to change).")
        except Exception:      # noqa: BLE001 - the report is optional
            pass
        # the app (not proxy.stop()) persists strategy memory AFTER the
        # system proxy is back — stop() itself must not do disk I/O.
        # OFF THE UI THREAD: the write is DPAPI encrypt + two fsync'd
        # files, and it used to run right here in the click handler - the
        # window stalled for that long exactly when the user pressed Stop
        # and the "internet restored" toast went out late.
        if proxy is not None:
            try:
                threading.Thread(target=proxy.persist_strat_memory,
                                 daemon=True).start()
            except Exception:   # noqa: BLE001 - a save must never block Stop
                pass
        # CLI-tool routing: the env entries MUST NOT outlive the proxy —
        # a stale HTTP_PROXY pointing at a dead port would break git/curl/
        # pip wholesale. Value-matched removal never touches a foreign entry.
        try:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=_cli_env_excluded(self.cfg))
            if cleared:
                self.log.ok("CLI-tool routing cleared (" + detail + ").")
            elif self.cfg.env_proxy:
                self.log.info("CLI-tool routing: nothing to clear (" + detail + ").")
        except Exception as exc:
            # noqa: BLE001 — cleanup must never block the stop path, but a
            # FAILURE must not be silent either: stale env entries pointing
            # at the dead port break git/curl/pip until the next launch
            if getattr(self.cfg, "env_proxy", False):
                self.log.warn(
                    "Could not clear the CLI-tool env entries: "
                    f"{exc} — run HookIP once more (the launch self-heal "
                    "clears them), or remove HTTP_PROXY/HTTPS_PROXY "
                    "manually.")
        self._set_running_ui(False)
        if tell_user:
            # HONEST toast: say what actually happened (backup restore vs
            # direct fallback) instead of always claiming 'your normal
            # connection is back'
            notify.notify("HookIP — internet restored",
                          "Proxy stopped. Your normal connection is back."
                          if restored else
                          "Proxy stopped — Windows is set to a direct "
                          "connection (your previous proxy settings could "
                          "not be restored this session).", expiration_min=15)
        # same honesty check as the 'Restore internet' button: the registry
        # restore can succeed while the network itself refuses direct access
        threading.Thread(target=self._post_restore_probe, daemon=True).start()

    @staticmethod
    def _display_signature(plan):
        """Stable tuple for the display facts that change layout limits."""
        try:
            return (int(plan.get("work_w", 0)),
                    int(plan.get("work_h", 0)),
                    round(float(plan.get("scale", 1.0)), 2),
                    int(plan.get("virt_x", 0)),
                    int(plan.get("virt_y", 0)),
                    int(plan.get("virt_w", 0)),
                    int(plan.get("virt_h", 0)),
                    bool(plan.get("compact", False)))
        except (TypeError, ValueError, AttributeError):
            return ()

    # A plain 2.5 s timer cannot slip this much on a healthy UI thread. A
    # store call, a tab build or one heavy repaint measured at most 1.2 s
    # in the reporting log (the two "UI THREAD BLOCKED" lines are exactly
    # that), so 8 s still cannot be a busy frame while a real sleep (>= 12 s
    # of suspended monotonic-or-not ticks) is always far above it.
    _SLEEP_GAP_MIN_S = 8.0
    # ONE SLEEP, ONE REPORT - and no report for a sleep that was not one.
    _SLEEP_WAKE_QUIET_S = 900.0

    def _sleep_gap_watch(self):
        """Fallback sleep detection: notice a WALL-CLOCK gap on the Tk thread.

        A WNDPROC delivered PBT_APMSUSPEND is the primary signal, but it can
        be missed (hybrid/modern standby can resume a process without a
        matching power broadcast, RDP sessions, a crashed watcher). The
        monotonic clock KEEPS RUNNING through a suspend while a 2.5 s timer
        does not, so a gap of >= _SLEEP_GAP_MIN_S here means the machine slept.

        THE WATCHER NEVER TOUCHES THE PROXY. It used to run the full suspend
        path and set the sleep memory, so EVERY plain Stop reported "Resume
        detected by the fallback probe after a 30 s pause (no power
        broadcast)" about 30 s later (the reporting log shows exactly three
        of those, each ~30 s after Stop) and then claimed the NEXT real
        wake-up as well, suppressing its line. Stopping on purpose is not a
        sleep: the proxy is already off and the connection is direct.
        """
        try:
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            _now = time.monotonic()
            _last = getattr(self, "_gap_watch_at", None)
            self._gap_watch_at = _now
            if _last is None or (_now - _last) < self._SLEEP_GAP_MIN_S:
                return
            _gap = _now - _last
            # A STOP IS NOT A SLEEP: when the proxy was already off the only
            # work left is re-reading the pooled DNS/DoH state.
            if not getattr(self, "running", False):
                self._post_wake_recovery()
                return
            _sus = getattr(self, "_sleep_suspend_at", None)
            _already = _sus is not None and (_now - _sus) < _gap + 90.0
            # ONE REPORT PER SLEEP: the power broadcast says who, the watcher
            # says when. A log showed both - "restoring the system proxy
            # before suspend…" AND "wake detected after a 3427 s pause" 200 ms
            # apart, because the suspend broadcast had been missed.
            self._sleep_wake_claimed = True
            self._sleep_suspend_at = None      # consumed by this report
            if not _already:
                self.log.info(
                    f"System wake detected after a {_gap:.0f} s pause "
                    "(sleep/standby) — re-checking the network.")
            # a sleep that never reported itself left the proxy engaged the
            # whole time: restore it now (idempotent, and silent when the
            # proxy was already off)
            if not getattr(self, "_close_done", False):
                self._handle_suspend(source="timer", gap=_gap)
            self._post_wake_recovery()
        except (tk.TclError, RuntimeError, AttributeError):
            return

    def _post_wake_recovery(self):
        """Shared by the power broadcast and the gap watcher."""
        try:
            _proxy = getattr(self, "proxy", None)
            if _proxy is not None:
                _proxy.reset_adaptive_state()
        except Exception:      # noqa: BLE001 - best effort
            pass
        # NOT a display change (see _display_watch): clearing the signature
        # made the next tick log "Display changed: WxH work area" and re-fit
        # the window on EVERY wake, twice per sleep in the reporting log
        # (the resume line, then the display line one second later) - the
        # user reads a monitor fault that never happened.
        self._monitor_count = None
        self._pre_apply_tries = 0
        # REBASELINE THE STALL PROBES: after a suspend the beats are hours
        # stale, and whichever watchdog thread runs first would otherwise
        # report a "UI THREAD BLOCKED for 5720 s" that never happened (a
        # real export showed exactly that). The sleep path knows the truth;
        # tell the watchdog instead of letting it guess.
        try:
            _now = time.monotonic()
            self._ui_beat = _now
            self._ui_beat_slow = _now
            self._ui_stall = False
        except (AttributeError, TypeError):
            pass
        self._dash_dirty = True
        self._log_dirty = True
        self._dash_schedule(250)

    def _display_watch(self):
        """Detect a Windows scale/monitor change and adapt the window.

        Windows does not reliably deliver WM_DPICHANGED to Tk, and Tk may
        bitmap-scale instead. Re-reading the same startup APIs is cheap
        (a few hundred microseconds) and catches both a Settings scale
        change and a move to a different-resolution screen.
        """
        try:
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            # ONE 2.5 s TIMER FOR BOTH SYSTEM SIGNALS: the sleep-gap probe
            # and the display check are independent facts sampled at the
            # same cadence - two timer chains meant two UI wake-ups, two
            # Tk round-trips and two chances to land mid-gesture.
            try:
                self._sleep_gap_watch()
            except (tk.TclError, RuntimeError, AttributeError):
                pass
            # LINK TYPE ON THE SAME TICK (one timer, rule 11): a laptop
            # that moves from the cable to Wi-Fi - or a VPN that comes up
            # and takes the default route - changes WHICH network the user
            # is really on, and that is exactly when "the site stopped
            # working" gets reported. Detected here, named in the log and
            # in the status bar.
            # LINK TYPE EVERY 15 s, NOT EVERY 2.5 s: active_link() walks the
            # adapter table (measured 1.79 ms - the single most expensive
            # thing this tick did, ~0.7 % of a core for a value that changes
            # when a cable moves, not between frames)
            _now_link = time.monotonic()
            if _now_link - getattr(self, "_link_probe_at", 0.0) < 15.0:
                _kind = _name = None      # not due: keep the current state
            else:
                self._link_probe_at = _now_link
                try:
                    from . import netif as _netif
                    _kind, _name = _netif.active_link()
                except Exception:      # noqa: BLE001 - detection only
                    _kind, _name = "", ""
            _prev_kind = getattr(self, "_link_kind", "")
            if _kind and _kind != _prev_kind:
                self._link_kind = _kind
                self._link_name = _name
                if _prev_kind:
                    try:
                        self.log.info(
                            f"Network link changed: {_prev_kind} -> {_kind}"
                            + (f" ({_name})" if _name else ""))
                    except Exception:   # noqa: BLE001
                        pass
                try:
                    self._status_refresh_now()
                except Exception:   # noqa: BLE001
                    pass
            plan = _display_metrics(self.root)
            sig = self._display_signature(plan)
            # COUNT MONITORS TOO: plugging in a second screen can leave the
            # work area and the window untouched, so the old signature was
            # blind to it — yet a maximized window must be re-fitted to the
            # monitor it now lives on.
            # AFTER A SLEEP THE SIGNATURE IS UNKNOWN (cleared), which is NOT
            # an edit: the plan was applied before the machine slept and the
            # monitors did not move. Stamp it and stay quiet - re-applying
            # re-themed the window and logged a phantom 'Display changed'.
            if getattr(self, "_display_sig", None) is None:
                self._display_sig = sig
            elif sig != self._display_sig:
                self._display_sig = sig
                self._apply_display_plan(plan)
            _mons = _monitor_snapshot()
            _n = len(_mons)
            if _n and _n != getattr(self, "_monitor_count", None):
                _old_n = getattr(self, "_monitor_count", None)
                self._monitor_count = _n
                if _old_n is not None:
                    self.log.info(
                        f"Display layout changed: {_old_n} → {_n} "
                        "monitor(s) — window limits re-checked.")
                    self._apply_display_plan(plan)
            self.root.after(2500, self._display_watch)
        except (tk.TclError, RuntimeError, AttributeError):
            return

    def _apply_display_plan(self, plan):
        """Apply a runtime display profile without rebuilding the UI.

        Updates the minimum size, clamps a window that is now larger than
        the new work area, and pulls a now-off-screen window back into the
        reachable virtual desktop. Compact/non-compact is structural and
        is not toggled here; the current layout remains usable because
        the profile only tightens the MINIMUM and never shrinks content.
        """
        self._display = plan
        # a new scale/compact profile invalidates the Settings fit memo so
        # the next idle pass really re-applies the canvas width
        self._settings_fit_w = None
        try:
            self.root.minsize(plan["min_w"], plan["min_h"])
        except (tk.TclError, KeyError):
            pass
        try:
            w = int(self.root.winfo_width())
            h = int(self.root.winfo_height())
            max_w = int(plan.get("max_w", w) or w)
            max_h = int(plan.get("max_h", h) or h)
            new_w = max(int(plan["min_w"]), min(w, max_w))
            new_h = max(int(plan["min_h"]), min(h, max_h))
            if (new_w, new_h) != (w, h):
                self.root.geometry(f"{new_w}x{new_h}")
        except (tk.TclError, AttributeError, KeyError, ValueError):
            pass
        # a monitor removed/changed can leave the saved position outside
        # the virtual desktop: move it to a reachable strip, keep it
        # otherwise exactly where the user put it
        try:
            vx = int(plan.get("virt_x", 0))
            vy = int(plan.get("virt_y", 0))
            vw = int(plan.get("virt_w", plan.get("work_w", 1280)))
            vh = int(plan.get("virt_h", plan.get("work_h", 720)))
            x, y = self.root.winfo_x(), self.root.winfo_y()
            if (x > vx + vw - 120 or y > vy + vh - 60
                    or x + 120 < vx or y + 60 < vy):
                self.root.geometry(f"+{vx + 20}+{vy + 20}")
        except (tk.TclError, AttributeError, KeyError, ValueError):
            pass
        self._pre_apply_tries = 0
        self._resize_until = 0.0
        self._move_until = 0.0
        App._statusbar_reflow(self)    # deferred traffic segment, once
        try:
            self._refit_settings()
            self._reflow_header()
            self._dash_schedule(0)   # claimed: never a second dash timer
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        try:
            self.log.info(
                f"Display changed: {plan.get('work_w')}x{plan.get('work_h')} "
                f"work area at {float(plan.get('scale', 1.0)) * 100:.0f}% — "
                "window limits updated.")
        except Exception:      # noqa: BLE001 — cosmetic diagnostic
            pass

    def _on_window_present(self, event=None):
        """One coalesced present pass after Map/Visibility (Win10/11).

        Restore, maximize, a DPI/monitor move and a taskbar un-hide can
        all reach the window without a usable Configure: the canvas, the
        Settings columns and the dashboard then keep their previous
        geometry until the next unrelated event. This pass re-applies the
        current geometry AND the skipped pre-draw, once.
        """
        try:
            if event is not None and getattr(event, "widget", None) is not self.root:
                return
        except (tk.TclError, AttributeError):
            return
        if getattr(self, "_present_after", None) is not None:
            return
        try:
            self._present_after = self.root.after(50, self._present_now)
        except (tk.TclError, RuntimeError):
            self._present_now()

    def _present_now(self):
        self._present_after = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if App._animating(self):
            self._defer_until_animation_end()
            return
        # a new present is new work: the gesture is over, clear its guards
        # and repaint ONCE (the shared settle body, never a copy of it)
        self._resize_until = 0.0
        self._move_until = 0.0
        self._paint_settled()

    def _on_root_configure(self, event=None):
        """Mark an active window resize; heavy widgets defer their paint."""
        try:
            if event is not None and getattr(event, "widget", None) is not self.root:
                return            # MOVING the window also emits <Configure>; its width/height do
            # not change. Treating a move as a resize froze the dashboard
            # and Activity log for 200 ms every drag step. Only a real size
            # change starts the resize deferral.
            try:
                size = (int(event.width), int(event.height)) if event is not None \
                    else (int(self.root.winfo_width()), int(self.root.winfo_height()))
            except (tk.TclError, AttributeError, TypeError, ValueError):
                # some Tk builds deliver a Configure without usable
                # width/height (restore/DPI transition): still run one
                # present pass rather than silently skipping the frame
                self._resize_until = time.monotonic() + 0.15
                if getattr(self, "_resize_after", None) is None:
                    try:
                        self._resize_after = self.root.after(
                            120, self._after_resize)
                    except (tk.TclError, RuntimeError):
                        self._resize_after = None
                return
            if size[0] <= 1 or size[1] <= 1:
                return
            if size == getattr(self, "_last_root_size", None):
                # Position-only move: dashboard/log may keep painting, but
                # diagnostics rows are deferred briefly so a drag does not
                # fight Treeview inserts.
                self._move_until = time.monotonic() + 0.15
                if getattr(self, "_move_after", None) is None:
                    try:
                        self._move_after = self.root.after(180, self._after_move)
                    except (tk.TclError, RuntimeError):
                        self._move_after = None
                return
            self._last_root_size = size
            self._resize_until = time.monotonic() + 0.20
            if getattr(self, "_resize_after", None) is not None:
                return
            self._resize_after = self.root.after(230, self._after_resize)
        except (tk.TclError, AttributeError, RuntimeError):
            pass

    def _paint_settled(self):
        """ONE repaint for a settled gesture - the only body for it.

        A present, a resize settle and a move settle each carried their
        own copy of "cancel the others, re-fit Settings, repaint the
        dashboard, wake the log pump, flush diagnostics, then request the
        pre-draw". Three copies drift apart (they already had: only two
        cancelled the pending present) and they stack on one interaction
        (a maximize fires a present AND a resize settle). Returns False
        when a gesture is still live and the caller must wait.
        """
        now = time.monotonic()
        if (now < getattr(self, "_resize_until", 0.0)
                or now < getattr(self, "_move_until", 0.0)):
            return False
        self._pre_apply_tries = 0       # a settle is NEW work
        App._statusbar_reflow(self)
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        try:
            if self.nb.select() == getattr(self, "_dash_tab", ""):
                self._dash_schedule(0)
            self._schedule_log_pump(0)
            _schedule_diag(self, 0)
        except (tk.TclError, RuntimeError, AttributeError):
            pass      # headless/duck-typed test App without these helpers
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            self._wake_pre_apply()
        return True

    def _after_move(self):
        """One coalesced repaint after the last position-only Configure.

        Moving a window fires hundreds of Configure events while its size
        is unchanged. Heavy widgets defer while `_move_until` is live; the
        old code had no wake-up timer for a move, so the dashboard could
        wait for its next 0.5–1 s cadence and the log waited for unrelated
        traffic. Repaint once real movement has settled.
        """
        self._move_after = None
        # ONE SETTLE, NOT TWO (same rule as _after_resize): a pending
        # "present" would repeat this repaint immediately after it.
        _pa = getattr(self, "_present_after", None)
        if _pa is not None:
            try:
                self.root.after_cancel(_pa)
            except (tk.TclError, ValueError, RuntimeError):
                pass
            self._present_after = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if App._animating(self):
            self._defer_until_animation_end()
            return
        if not self._paint_settled():
            try:
                self._move_after = self.root.after(80, self._after_move)
            except (tk.TclError, RuntimeError):
                self._move_after = None

    def _refit_settings(self):
        """Apply the CURRENT canvas width to the Settings form (idle pass).

        Covers the frame a resize/settle raced: without it the form could
        stay at the previous width until the next user-driven Configure.
        """
        canvas = getattr(self, "_settings_canvas", None)
        wid = getattr(self, "_settings_window_id", None)
        if canvas is None or wid is None:
            return
        try:
            if not canvas.winfo_exists():
                return
            w = int(canvas.winfo_width())
            if w <= 1:
                return
            # NO RE-LAYOUT WHEN NOTHING CHANGED: this runs on EVERY
            # pre-apply pass, resize settle, move settle and present. The
            # itemconfigure(width) forces the embedded form (200+ widgets)
            # to re-layout, and bbox("all") walks every canvas item - both
            # for an identical width. The memo makes a settled window pay
            # nothing; a display/scale change clears it.
            if w == getattr(self, "_settings_fit_w", None):
                return
            canvas.itemconfigure(wid, width=w)
            canvas.configure(scrollregion=canvas.bbox("all"))
            self._settings_fit_w = w
            reflow = getattr(self, "_settings_reflow", None)
            if reflow is not None:
                # pass the width just applied: reading it back would return
                # the PREVIOUS size and keep the old column count
                reflow(width=w)
        except (tk.TclError, RuntimeError, AttributeError, ValueError):
            pass

    def _pre_apply(self):
        """One extra short pass that applies a skipped pre-draw.

        The dashboard/log guards intentionally skip painting while a tab is
        hidden or a drag/scroll is live; the flags they set are consumed
        here so the first visible moment shows current data instead of
        waiting for the next cadence tick. Bounded: a still-busy window just
        reschedules once more via the normal idle repaint path.
        """
        # PRE-APPLY OWNS NO MOVE TIMER: clearing `_move_after` here made the
        # still-armed move settle believe it had already run, so
        # `_on_root_configure` never re-armed it and a repaint scheduled from
        # this chain could silently disappear (the bar froze until the next
        # unrelated event).
        self._pre_apply_after = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if App._animating(self):
            self._defer_until_animation_end()
            return
        if App._log_pressure(self):
            # LOG PRESSURE: do not add a dashboard/log layout pass on top
            # of a now-oversized Text widget. The count marks the fallback;
            # the normal cadence resumes when the busy window expires.
            self._dash_dirty = True
            self._log_dirty = True
            self._schedule_log_pump(250)
            # RE-ARM EVERY 250 ms: this used to return WITHOUT scheduling
            # anything, so the only thing that could wake the chain again
            # was the log pump - and once it drained (_log_dirty cleared)
            # the dashboard flag stayed set with NOBODY left to apply it.
            # The bar then froze until an unrelated event.
            self._wake_pre_apply(250)
            return
        # NEW DIRT STARTS A NEW BUDGET: an exhausted chain must not be
        # permanently disabled just because the timer/pre-draw bumped the
        # budget earlier. The pre-draw freezes the count for the next
        # _PREAPPLY_BUDGET frames; _dash_schedule()/a fresh gesture resets it.
        _tries = getattr(self, "_pre_apply_tries", 0) + 1
        self._pre_apply_tries = _tries
        if _tries > 4:
            self._pre_apply_tries = 0
            return
        self._ui_beat_now()
        _t0 = time.perf_counter()
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        try:
            if getattr(self, "_dash_dirty", False):
                self._refresh_dashboard()
            # MARK CONSUMED *and* render: a successful render clears its own
            # flag, but a skipped one (hidden tab / gesture) must still make
            # this chain re-arm exactly once more — never forever.
            if getattr(self, "_log_dirty", False):
                self._log_dirty = False
                self._schedule_log_pump(0)
            _schedule_diag(self, 0)
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        try:
            self._perf_slow("Pre-draw pass",
                            (time.perf_counter() - _t0) * 1000.0)
        except AttributeError:
            pass            # duck-typed test App without the hook
        # a guard may have skipped this pass too (tab hidden / gesture):
        # one more request through the SAME owner, never a private chain
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            self._wake_pre_apply()
        else:
            self._pre_apply_tries = 0

    # the ONE wake-up that applies frames a guard skipped
    _PRE_APPLY_MS = 40

    def _wake_pre_apply(self, delay=None):
        """REQUEST the coalesced pre-draw pass - never arm it directly.

        Every eager caller (a tab becoming visible, the animation end, a
        present, a resize/move settle) used to arm its OWN
        `after(40, _pre_apply)`, and `_pre_apply` re-armed itself while a
        dirty flag survived. Two timers, two full passes, same frame.
        One claimed timer, like `_dash_schedule`: a later request only
        ever moves THIS one earlier."""
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        _d = int(App._PRE_APPLY_MS if delay is None else delay)
        aid = getattr(self, "_pre_apply_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError, RuntimeError):
                pass
        try:
            self._pre_apply_after = self.root.after(
                max(1, _d), self._pre_apply)
        except (tk.TclError, RuntimeError):
            self._pre_apply_after = None

    def _after_resize(self):
        """One refresh 230 ms after the LAST resize event."""
        self._resize_after = None
        # ONE SETTLE, NOT TWO: a pending "present" (armed 50 ms after the
        # last Configure) and this settle both re-laid out the dashboard
        # and the log. Two full passes back-to-back is the hitch felt when
        # a drag ends - this pass does everything present would do.
        _pa = getattr(self, "_present_after", None)
        if _pa is not None:
            try:
                self.root.after_cancel(_pa)
            except (tk.TclError, ValueError, RuntimeError):
                pass
            self._present_after = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if App._animating(self):
            self._defer_until_animation_end()
            return
        # A long drag keeps updating _resize_until. The old one-shot timer
        # fired 230 ms after the FIRST Configure and refreshed the whole
        # dashboard/log in the MIDDLE of the drag. Wait for real idle.
        _now = time.monotonic()
        if (_now < getattr(self, "_resize_until", 0.0)
                or _now < getattr(self, "_move_until", 0.0)):
            try:
                self._resize_after = self.root.after(80, self._after_resize)
            except (tk.TclError, RuntimeError):
                pass
            return
        # THE GESTURE IS OVER: one settle pass for the whole gesture.
        self._paint_settled()
        if not self._built_tabs:          # nothing built yet: nothing stale
            return
        # the dashboard caches survive a resize, but the TABLES re-fit
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            self._wake_pre_apply()

    # --- WHERE A RESIZE FRAME'S TIME ACTUALLY GOES (measured) -------------
    # A resize frame on a real window (log filled) costs ~80-90 ms. Split by
    # phase and by systematically hiding regions:
    #   shell only (root + header + status bar)       ~23 ms
    #   the notebook's visible content              +~55 ms  (troughs)
    #   Windows repaint of a live window            the rest; the same
    #     resize off-screen measured 32 ms vs 116 ms on-screen.
    # Our own scheduled passes are ~1 ms per frame (_refresh_dashboard,
    # _paint_settled, _after_resize, _pump_diag, _refit_settings), and a
    # header reflow on a settled window is 0.018 ms (fast path) - so the
    # pre-draw/cadence work is NOT the resize lag. Pinning the content's
    # size during a live drag was tried and measured: it removed the
    # ~30 ms of layout but made the visible frames 3x slower (93.8 ->
    # 277 ms) because every step then invalidates the same fixed region
    # and Windows re-composites it, so it was REVERTED. The remaining cost
    # is Tk's own per-widget layout of expensive widgets (scrollable
    # Settings form, the Text log) multiplied by drag steps, and it
    # shrinks only by making those widgets cheaper; do not chase it in the
    # redraw timers.

    def _pixel_reqwidth(self, widget, text=None):
        """Requested width of a widget in PIXELS, measured even while it
        is not mapped.

        winfo_reqwidth()/winfo_width() return 1 for a never-mapped widget
        and a stale value for one that was just unmapped - exactly the
        states the header reflow makes decisions in. Asking Tk for the
        natural geometry (self.root.tk.call("winfo", "reqwidth", w)) is the
        same value a real layout would use. Returns 0 when unavailable.

        `text` measures the width the widget WOULD need with that label,
        without configuring it first. Setting the text to find out is what
        forced a full re-layout inside the header reflow on every resize
        frame; the header only needs to know the number.

        When the widget has a `width` in CHARACTERS that width wins in Tk
        (the label cannot change it - verified: a 14-char button measures
        158 px with either Restore label). Then the CURRENT requested width
        is the exact answer and is returned, so no font arithmetic is
        invented here.
        """
        try:
            if text is not None:
                try:
                    wspec = str(widget.cget("width")).strip()
                    if wspec and not wspec.startswith("-") and \
                            wspec.replace("c", "").isdigit():
                        return int(self.root.tk.call("winfo", "reqwidth",
                                                     widget))
                except (tk.TclError, ValueError, TypeError):
                    pass
            return int(self.root.tk.call("winfo", "reqwidth", widget))
        except (tk.TclError, ValueError, TypeError):
            return 0

    def _reflow_header(self, event=None):
        """Fit the header by MEASURED width, not a magic threshold.

        The old rule hid the port badge below a fixed 800 px. Between that
        threshold and the point where the pills actually stop fitting, the
        left-packed pills were CLIPPED by the right-packed action cluster -
        the port badge rendered as a cut "…0.0.1:8" box hard against the
        Start button (the reported overlap). It also never re-ran when the
        VPN pill appeared later, which is exactly when the header gets
        tight.

        Stages, measured with winfo_reqwidth (real Tk layout, no guesses):
          1. full labels + the port badge
          2. shortened Restore label + the port badge
          3. badge dropped (the status pill and the buttons always win)
        The badge is excluded from the sum and its width added back, so the
        decision cannot flap between "hidden because it did not fit" and
        "fits because it is hidden".

        TWO STAGES (measured): this runs on EVERY header <Configure>, and
        the body used to call update_idletasks() up to three times - a full
        recursive re-layout of the window. On a resize frame that measured
        up to 160 ms and was the largest app-side cost of a drag. The
        fast path runs the same decision against the widths Tk already
        knows (no forced layout) and only re-measures after actually
        changing a label, because that is the only case where the
        requested widths can move.
        """
        try:
            head = self.status_pill.master
        except (tk.TclError, AttributeError):
            return
        try:
            width = int(event.width) if event is not None \
                else int(head.winfo_width())
        except (tk.TclError, AttributeError, TypeError, ValueError):
            return
        if width <= 1:
            return
        badge = self.port_badge
        _rb = getattr(self, "restore_btn", None)
        try:
            _kids = [w for w in head.winfo_children() if w.winfo_manager()]
            _badge_w = badge.winfo_reqwidth()
            if not badge.winfo_ismapped():
                _badge_w = self._pixel_reqwidth(badge) or _badge_w
        except (tk.TclError, AttributeError):
            return
        _full = "↻  Restore internet"
        _short = "↻ Restore"

        def _total(restore_txt):
            """Requested width of everything EXCEPT the badge (+ margins).

            Uses the widget the label WOULD need at `restore_txt` instead
            of writing the text to find out: configuring the button is what
            forced the re-layout, and the measurement is what reflow needs,
            not a repaint of a label the user is not reading mid-drag.
            """
            try:
                out = 0
                for w in _kids:
                    if w is badge:
                        continue
                    if w is _rb:
                        out += self._pixel_reqwidth(w, restore_txt)
                    else:
                        out += int(w.winfo_reqwidth())
                return out + 8 * max(1, len(_kids) - 1)
            except tk.TclError:
                return 0

        try:
            total = _total(_full)
            # decide from widths alone (no forced layout, no configure)
            if total + _badge_w > width and _rb is not None:
                total = _total(_short)
                want_txt = _short
            else:
                want_txt = _full
            _show_badge = (total + _badge_w) <= width
            changed = False
            if _rb is not None and str(_rb.cget("text")) != want_txt:
                _rb.configure(text=want_txt)
                changed = True
            _mapped = bool(badge.winfo_manager())
            if _show_badge and not _mapped:
                badge.pack(side="left", before=self.status_pill)
                changed = True
            elif not _show_badge and _mapped:
                badge.pack_forget()
                changed = True
            self._header_narrow = not _show_badge
            if changed:
                # ONLY now can the requested widths differ from what was
                # measured above, so this is the one place that rebuilds
                # the header layout (once per real state change, not per
                # Configure event).
                head.update_idletasks()
        except (tk.TclError, AttributeError) as exc:
            # NOT silent: a failing reflow is how the header overlap comes
            # back, and the old `pass` left no trace to diagnose it with.
            _now = time.monotonic()
            if _now - getattr(self, "_reflow_err_at", 0.0) > 60.0:
                self._reflow_err_at = _now
                try:
                    self.log.debug("header reflow failed: "
                                   f"{type(exc).__name__}: {exc}")
                except Exception:   # noqa: BLE001
                    pass
    @staticmethod
    def _motion_ok():
        """Respect Windows' animation preference and skip decorative
        motion on remote sessions. Alpha/card animation is nice on a
        normal desktop but visibly slow on RDP or a low-end machine."""
        if os.name != "nt":
            return True
        try:
            import ctypes
            from ctypes import wintypes as _wt
            user32 = ctypes.windll.user32
            # SM_REMOTESESSION: RDP deserves no animation
            if user32.GetSystemMetrics(0x1000):
                return False
            enabled = _wt.BOOL(True)
            # SPI_GETCLIENTAREAANIMATION (Windows "Show animations")
            if not user32.SystemParametersInfoW(
                    0x1042, 0, ctypes.byref(enabled), 0):
                return True     # query unsupported: do not disable motion
            return bool(enabled.value)
        except Exception:       # noqa: BLE001 — cosmetic only
            return True

    # the motion preference is queried ONCE per process (the WinRT/DWM
    # call is not free, and the value cannot change mid-session for us)
    _motion_cached: "bool | None" = None

    @staticmethod
    def _motion_pref():
        """Windows' animation preference, QUERIED ONCE.

        _motion_ok() is checked per animation STEP; each call is two
        SystemParametersInfoW round-trips (a session change can block for
        ~1 ms), which is exactly what makes a 12 ms frame land late. The
        preference changes on a Settings click, not between frames, so one
        answer per process is enough; HOOKIP_MOTION=0/1 overrides it for a
        deliberate test run."""
        cached = App._motion_cached
        if cached is not None:
            return cached
        env = str(os.environ.get("HOOKIP_MOTION", "")).strip().lower()
        if env in ("0", "off", "false", "no"):
            val = False
        elif env in ("1", "on", "true", "yes"):
            val = True
        else:
            val = App._motion_query()
        App._motion_cached = val = bool(val)
        return val

    @staticmethod
    def _motion_query():
        """The one system query behind _motion_pref (never raises)."""
        if os.name != "nt":
            return True
        try:
            import ctypes
            from ctypes import wintypes as _wt
            user32 = ctypes.windll.user32
            if user32.GetSystemMetrics(0x1000):      # SM_REMOTESESSION
                return False
            enabled = _wt.BOOL(True)
            if not user32.SystemParametersInfoW(
                    0x1042, 0, ctypes.byref(enabled), 0):   # SPI_GETCLIENT...
                return True
            return bool(enabled.value)
        except Exception:       # noqa: BLE001 - cosmetic only
            return True

    # A render this slow means the CONTENT is heavy, not that one frame
    # was unlucky: below it a slower cadence only feels laggier.
    _LOG_SLOW_MS = 120.0

    def _log_frame_cost(self, ms):
        """Decide, from one render cost, whether the log needs back-off.

        A BUSY VIEW IS NOT A BUSY MACHINE. This used to arm "pressure"
        (smaller window, slower cadence, full rebuilds) for TEN seconds
        on a >=45 ms render - which is exactly what a render takes while
        the user is dragging: the drag delays the layout, the slow frame
        then looks like a heavy machine, and the pressure path scanned
        and re-rendered a capped 1500-line window about every 2.5 s for
        the rest of the gesture. Measured: the same on-screen re-render
        cost ~47 ms at both 500 and 6000 buffered lines - the content
        never grew, the REBUILD did. So a frame that is merely "not
        instant" is ignored, and a slow frame during a gesture or while
        a report is being sent only shortens the NEXT wait; genuine
        pressure needs a slow frame on a settled window.
        """
        if ms < 45.0 or ms > 5000.0:
            return
        if App._gesture_live(self) or App._upload_live(self):
            self._log_slow_until = max(
                getattr(self, "_log_slow_until", 0.0),
                time.monotonic() + 1.0)
            return
        if ms < App._LOG_SLOW_MS:
            return
        self._log_slow_until = time.monotonic() + 8.0
        self._log_fallback_until = time.monotonic() + 10.0
    def _log_pressure(self):
        """True while the long-session log is in bounded/busy mode."""
        return (time.monotonic() < getattr(self, "_log_fallback_until", 0.0)
                or bool(getattr(self, "_resource_hot", False)))

    # ---- ONE definition of "the user is moving the window" ---------------
    def _gesture_live(self, now=None):
        """True while a resize or a move is still in progress.

        Used by every heavy pass. A drag makes Tk's own layout the busiest
        thing in the process, so nothing that costs milliseconds may run
        between two Configure events - that is what turns a smooth drag into
        a stutter.
        """
        _now = time.monotonic() if now is None else now
        return (_now < getattr(self, "_resize_until", 0.0)
                or _now < getattr(self, "_move_until", 0.0))

    def _upload_live(self):
        """True while an error-report upload is in flight.

        Reported symptom: "sending a bug report while dragging resizes the
        window and makes it lag". The HTTP POST is on a worker thread, but
        every line it logs (and the progress/status text) lands in the
        Activity log and the Diagnostics tab, i.e. on the UI thread. While
        that is happening the log pump must NOT do a full re-render on top of
        the drag; queued lines are painted once the upload ends.
        """
        try:
            _d = getattr(self, "diag", None)
            _s = getattr(_d, "sender", None) if _d is not None else None
            if _s is None:
                return False
            return bool(getattr(_s, "_inflight", False))
        except Exception:       # noqa: BLE001 - never block the pump
            return False

    def _animating(self):
        """Duck-typed guard: a test/headless app may not implement the probe."""
        try:
            return bool(self._animation_active())
        except AttributeError:
            return False

    def _animation_active(self):
        """True while the launch fade/bloom owns the UI.

        Every heavy pass (dashboard, log pump, Settings re-fit, present)
        checks this: mixing a canvas re-layout into an alpha/bloom frame
        is what produced the visible skipped frames at launch.
        """
        return time.monotonic() < getattr(self, "_anim_until", 0.0)

    def _after_animation(self):
        self._anim_followup = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        self._pre_apply_tries = 0
        self._dash_dirty = True
        self._log_dirty = True
        self._schedule_log_pump(0)
        App._statusbar_reflow(self)
        try:
            self._present_now()
        except (tk.TclError, RuntimeError, AttributeError):
            pass

    def _defer_until_animation_end(self):
        """Schedule one follow-up just after the launch animation."""
        if getattr(self, "_anim_followup", None) is not None:
            return
        delay = max(16, int((getattr(self, "_anim_until", 0.0)
                             - time.monotonic()) * 1000) + 16)
        try:
            self._anim_followup = self.root.after(
                delay, self._after_animation)
        except (tk.TclError, RuntimeError):
            self._anim_followup = None

    def _fade_in(self):
        """Launch entrance: the window fades in, then the cards bloom.

        SPOTLIGHT, WITH A LAYOUT GUARD: alpha is tweened through three
        Windows spotlights (0.65 -> 0.8 -> 0.92 -> 1.0) with per-frame
        gamma easing, so it is ~30 smooth frames at the DWM's 14 fps
        ceiling (one alpha set measured 0.14 ms; the ceiling is the
        compositor, not us). A spotlight resize moves the window's LAYOUT,
        so it runs on a QUIET window: if this session already has
        geometry state history (remember=on) the window resizes once, and
        the fade instead uses the plain-`-alpha` path with far more
        frames. Reduced motion / RDP skips all of it.

        PAINT FIRST, THEN SHOW: alpha stays 0 until Tk is IDLE for the
        first time (the map and the first paint are done), so the window
        appears already drawn instead of stuttering through frame 0
        (~150-190 ms measured) half-painted.
        """
        if not self._motion_ok():
            self._anim_until = 0.0
            try:
                self.root.attributes("-alpha", 1.0)
                # Setting alpha (even to 1.0) can add WS_EX_LAYERED;
                # without this the reduced-motion/RDP path would keep the
                # expensive DWM composition path for the whole session.
                self._drop_layered_window()
            except (tk.TclError, AttributeError):
                pass
            return
        try:
            if self.root.state() != "normal":
                return
        except (tk.TclError, AttributeError):
            return
        try:
            self.root.attributes("-alpha", 0.0)
        except (tk.TclError, AttributeError):
            return
        # AN INTERRUPTED FADE MUST NOT LEAVE THE WINDOW TRANSPARENT
        try:
            _guard = getattr(self, "_fade_guard", None)
            if _guard is not None:
                self.root.after_cancel(_guard)
        except (tk.TclError, ValueError):
            pass
        try:
            self._fade_guard = self.root.after(1700, self._fade_safety_net)
        except (tk.TclError, AttributeError):
            self._fade_guard = None

        start = time.monotonic()
        # 0.08 s "soft start", then the per-frame budget below decides how
        # many real frames the compositor can take; the whole settle is
        # capped by _FADE_MAX_MS so a slow display never waits on it.
        duration = 0.08
        self._anim_until = start + duration + 0.42
        # ~equal perceived steps: the critically damped curve is ~90 %
        # done at p=0.5, so linear alpha looked like two jumps then a
        # crawl. sqrt(p) spends the frames where the eye can see change.
        _curve = staticmethod(lambda p: math.sqrt(max(0.0, min(1.0, p))))
        _slow = {"n": 0, "last": start}
        _plan = {"spot": False, "spot_i": 0}
        # (a spotlight IS "one resize" as far as the plan is concerned)
        try:
            _remember = bool(self.cfg.remember) if hasattr(self, "cfg") \
                else False
        except (AttributeError, tk.TclError):
            _remember = False
        _plan["spot"] = _remember

        def _alpha_set(alpha):
            self.root.attributes("-alpha", alpha)

        def _finish():
            # (no fullscreen reset here any more: "_finish" ran only when
            # remember=on, which is exactly the setting users with a
            # maximized window have - honoring the policy is now done once,
            # in _lock_window_style, for every launch)
            try:
                _alpha_set(1.0)
            except (tk.TclError, AttributeError):
                pass
            self._drop_layered_window()
            self._launch_card_bloom()
            # keep heavy redraws out until the cards settle
            try:
                self.root.after(380, self._end_launch_animation)
            except (tk.TclError, RuntimeError):
                self._end_launch_animation()

        def _gamma(cur):
            # 0.65 -> 1.0 in gamma space keeps a uniform perceived step
            return 0.65 + 0.35 * _curve(cur)

        def step():
            try:
                if getattr(self, "_closing", None) and self._closing.is_set():
                    return
                now = time.monotonic()
                p = (now - start) / duration
                if p >= 1.0:
                    _finish()
                    return
                # THE NEXT DELAY IS THE FRAME WE JUST PAID FOR: a fixed
                # 12 ms re-arm on a 25 ms frame piles the calls up and the
                # animation lurches; a fixed long delay turns smooth into
                # slow. Aim for one fresh frame per tick instead.
                gap_ms = (now - _slow["last"]) * 1000.0
                _slow["last"] = now
                _t_a = time.perf_counter()
                if _plan["spot"]:
                    _spotlights = (0.65, 0.8, 0.92, 1.0)
                    if _plan["spot_i"] < len(_spotlights):
                        _plan["spot_i"] += 1
                        self.root.attributes(
                            "-alpha", _spotlights[_plan["spot_i"] - 1])
                else:
                    _alpha_set(_gamma(p))
                _alpha_ms = (time.perf_counter() - _t_a) * 1000.0
                if _alpha_ms > 18.0:
                    _slow["n"] += 1
                    if _slow["n"] >= 1:
                        self.log.debug(
                            "Launch fade ended early: an alpha change "
                            f"costs {_alpha_ms:.0f} ms on this display - "
                            "the animation would stutter.")
                        _finish()
                        return
                delay = int(max(8.0, min(33.0, 14.0 - gap_ms)))
                self.root.after(delay, step)
            except (tk.TclError, AttributeError, RuntimeError):
                try:
                    _alpha_set(1.0)
                    self._drop_layered_window()
                except Exception:      # noqa: BLE001 - last resort
                    pass

        def _begin():
            """First IDLE = the map and the first paint are done."""
            nonlocal start
            start = time.monotonic()
            self._anim_until = start + duration + 0.42
            _slow["last"] = start
            try:
                self.root.attributes("-alpha", 0.65)
            except (tk.TclError, AttributeError):
                return
            try:
                self.root.after(10, step)
            except tk.TclError:
                pass

        # after(0), NOT after_idle: an idle callback runs inside EVERY
        # update_idletasks(), and the app's own construction pumps
        # idletasks - so the fade began (and could finish) before the
        # window was even mapped, leaving the whole animation to a
        # handful of idle passes. A 0 ms timer needs the real event
        # loop (mainloop or an explicit update()), which is exactly
        # "the first idle after the window is mapped".
        try:
            self.root.after(0, _begin)
        except (tk.TclError, AttributeError):
            _begin()

    def _fade_safety_net(self):
        """End an interrupted fade: never leave the window invisible.

        A raised exception, a `quit()` mid-fade or a closed display could
        otherwise strand alpha below 1 (the guard timer is the last word,
        regardless of which frame died)."""
        self._fade_guard = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        try:
            if float(self.root.attributes("-alpha")) < 1.0:
                self.root.attributes("-alpha", 1.0)
                self._drop_layered_window()
        except (tk.TclError, AttributeError, TypeError, ValueError):
            return

    def _end_launch_animation(self):
        self._anim_until = 0.0
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        self._after_animation()

    def _drop_layered_window(self):
        """Remove WS_EX_LAYERED after the alpha fade.

        Tk keeps the window layered after "-alpha 1.0". A layered window
        goes through the DWM composition path on every resize; on lower-end
        GPUs that makes the ENTIRE window drag/jitter for the rest of the
        session even though it is fully opaque. Once the launch fade is
        over, strip the extended style and ask for a frame-changed redraw.
        """
        if os.name != "nt":
            return
        try:
            import ctypes
            user32 = ctypes.windll.user32
            hwnd = user32.GetParent(self.root.winfo_id())
            if not hwnd:
                return
            GWL_EXSTYLE, WS_EX_LAYERED = -20, 0x00080000
            style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            if not (style & WS_EX_LAYERED):
                return
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE,
                                  style & ~WS_EX_LAYERED)
            SWP_NOSIZE, SWP_NOMOVE = 0x0001, 0x0002
            SWP_NOZORDER, SWP_NOACTIVATE = 0x0004, 0x0010
            SWP_FRAMECHANGED = 0x0020
            user32.SetWindowPos(
                hwnd, 0, 0, 0, 0, 0,
                SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER
                | SWP_NOACTIVATE | SWP_FRAMECHANGED)
        except Exception:       # noqa: BLE001 — cosmetic/performance only
            pass

    def _launch_card_bloom(self):
        """Subtle staggered dashboard-card entrance after the window
        fade. The cards start one shade darker and settle into the normal
        PANEL colour; it is skipped for hidden/compact teardown and never
        changes any value or status colour."""
        surfaces = getattr(self, "_dash_card_surfaces", ())
        if not surfaces or not App._motion_pref():
            return
        try:
            if self.root.state() != "normal":
                return
        except (tk.TclError, AttributeError):
            return
        start = "#141a27"
        final = "#1b2130"
        # SIX SHADES AT ~14 ms, NOT FOUR AT 20 ms: the old bloom died
        # inside 60 ms, which the eye reads as one flash rather than an
        # entrance. Each step is ~0.3 ms of configure() work, so the
        # extra frames cost far less than one label re-colour storm.
        # 14 ms is also the longest frame this class of work measured
        # cheap enough to keep: the canvas/chart work is the expensive
        # kind (~0.5 ms per element), label recolours are not.
        _BLOOM_STEPS = 6
        _BLOOM_GAP_MS = 14
        _final_bg = {
            id(_c): _b for _c, _ls, _b in getattr(self, "_dash_card_surfaces",
                                                 ())}

        def _rgb(h):
            h = h.lstrip("#")
            return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)

        def _mix(a, b, t):
            ar, ag, ab = _rgb(a)
            br, bg, bb = _rgb(b)
            return "#%02x%02x%02x" % (
                int(ar + (br - ar) * t),
                int(ag + (bg - ag) * t),
                int(ab + (bb - ab) * t))

        # SHADES ARE PRECOMPUTED: _mix() used to run per card PER STEP
        # (string parsing, float math, formatting) inside the frame; six
        # shades for the whole bloom are computed once, before the first
        # timer, so a step is pure configure() calls.
        shades = [_mix(start, final,
                       _nativeparser.spring01(k / float(_BLOOM_STEPS - 1)))
                  for k in range(_BLOOM_STEPS)]
        # ADAPTIVE CUT-OFF (same rule as the launch fade): a card repaint
        # re-colours the card AND every label inside it. On a slow display
        # the first step already overruns a frame; snapping THAT CARD to
        # its final colour is smoother than stuttering through it.
        # A card that finishes early is remembered by id() - NEVER by
        # index, because tuple.pop() shifts every later index.
        done = getattr(self, "_bloom_done", None)
        if done is None:
            done = self._bloom_done = set()

        def animate(idx, step_no, card, labels):
            try:
                if getattr(self, "_closing", None) and self._closing.is_set():
                    return
                if id(card) in done:
                    return
                if step_no >= _BLOOM_STEPS - 1:
                    colour = _final_bg.get(id(card), final)
                    last = True
                else:
                    colour = shades[step_no]
                    last = False
                _t_b = time.perf_counter()
                card.configure(bg=colour)
                for lbl in labels:
                    lbl.configure(bg=colour)
                _cost_ms = (time.perf_counter() - _t_b) * 1000.0
                if not last and step_no == 0 and _cost_ms > 8.0:
                    done.add(id(card))
                    self.log.debug(
                        "Card bloom ended early: a card repaint costs "
                        f"{_cost_ms:.0f} ms on this display.")
                    return
                if last:
                    done.add(id(card))
                    return
                # ONE TIMER PER CARD, re-armed by itself: the six steps of
                # the six cards interleave instead of each card owning a
                # chain of after() calls booked up front.
                self.root.after(
                    _BLOOM_GAP_MS,
                    lambda: animate(idx, step_no + 1, card, labels))
            except (tk.TclError, AttributeError, RuntimeError):
                pass

        try:
            for idx, (card, labels, _bg) in enumerate(surfaces):
                card.configure(bg=start)
                for lbl in labels:
                    lbl.configure(bg=start)
                self.root.after(
                    30 + idx * 24, lambda i=idx, c=card, ls=labels:
                    animate(i, 0, c, ls))
        except (tk.TclError, RuntimeError):
            pass

    def _stop_pill_pulse(self):
        aid = getattr(self, "_pill_pulse_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        self._pill_pulse_after = None

    def _pill_pulse(self):
        """Running-state pulse: green → soft mint → green. One timer,
        no Canvas, no redraw storm; stops with the proxy."""
        self._pill_pulse_after = None
        _closing = getattr(self, "_closing", None)
        if _closing is not None and _closing.is_set():
            return
        if not getattr(self, "running", False):
            try:
                self.status_pill.configure(fg=MUTED)
            except tk.TclError:
                pass
            return
        if getattr(self, "_bypass_state", False):
            try:
                self.status_pill.configure(fg=WARN)
            except tk.TclError:
                pass
            return
        self._pill_phase = 1 - getattr(self, "_pill_phase", 0)
        try:
            self.status_pill.configure(
                fg=OK if self._pill_phase == 0 else OK_SOFT)
            self._pill_pulse_after = self.root.after(800, self._pill_pulse)
        except tk.TclError:
            self._pill_pulse_after = None
    def _set_bypass_state(self, on):
        """Show a bypassed state honestly: the proxy process can still
        be running while Windows points somewhere else (foreign PAC, a
        policy tool, a dead-port restore). '● Running' alone was a lie."""
        on = bool(on)
        if on == getattr(self, "_bypass_state", False):
            return
        self._bypass_state = on
        if not getattr(self, "running", False):
            return
        try:
            self._stop_pill_pulse()
        except Exception:          # noqa: BLE001 — fake/headless safety
            pass
        try:
            if on:
                self.status_pill.configure(
                    text="● Running — bypassed", fg=WARN)
                return
            self.status_pill.configure(text="● Running", fg=OK)
            self._pill_phase = 0
            self._pill_pulse_after = self.root.after(800, self._pill_pulse)
        except (tk.TclError, AttributeError):
            self._pill_pulse_after = None
    def _set_running_ui(self, running, starting=False):
        self._stop_pill_pulse()
        if starting:
            self._bypass_state = False
            self._bypass_seen = 0
            # the visible response to a Start click: the button says what
            # is happening INSTEAD of freezing on '▶ Start' while the
            # heavy startup work runs
            _set_state(self.start_btn, "disabled",
                       text="⏳  Starting…", bg=WARN, activebackground=WARN,
                       cursor="watch")
            self.status_pill.configure(text="● Starting…", fg=WARN)
        else:
            _set_state(
                self.start_btn, "normal",
                text="⏹  Stop" if running else "▶  Start",
                bg=BTN_ERR if running else BTN_OK,
                activebackground=BTN_ERR_HI if running else BTN_OK_HI,
                cursor="hand2")
            if running and getattr(self, "_bypass_state", False):
                self.status_pill.configure(
                    text="● Running — bypassed", fg=WARN)
            else:
                self.status_pill.configure(
                    text="● Running" if running else "● Stopped",
                    fg=OK if running else MUTED)
        if running and not getattr(self, "_bypass_state", False):
            # new UI animation: breathe the running indicator
            self._pill_phase = 0
            try:
                self._pill_pulse_after = self.root.after(
                    800, self._pill_pulse)
            except (tk.TclError, AttributeError):
                self._pill_pulse_after = None
        # WITH THE PILL, NOT 1.5 s LATER: the state segment is refreshed
        # immediately so "● Running" and "● Proxy: on ..." always agree -
        # the bar used to show "Proxy: stopped" for up to a tick after the
        # pill had already flipped.
        try:
            self._status_refresh_now()
        except Exception:      # noqa: BLE001 - cosmetic, never block Start
            pass
        if getattr(self, "start_tip", None):
            self.start_tip.set_text(
                "⏳ Starting the proxy — backing up your current settings, "
                "applying the system proxy and arming the crash watchdog. "
                "The button becomes ⏹ Stop when HookIP is ready."
                if starting else
                "⏹ Stop the proxy and restore your previous internet "
                "settings (you will get a confirmation notification)."
                if running else
                "▶ Turn the proxy on: fragments TLS handshakes so DPI can't "
                "read the site name, and points Windows at HookIP.\n"
                "Also sends a 'protecting you' notification.")
        # the native tray menu rebuilds its Start/Stop label from this
        # (starting=True grays the item out: a menu click during the
        # two-phase Start would otherwise be silently ignored)
        try:
            self.tray.set_menu_state(running, starting)
        except Exception:
            pass
        if self.tray.available:
            # the tooltip carries the LIVE port while running (the tray is
            # the surface users see when the window is hidden)
            tip = (f"{APP_NAME}{_title_tag()} — running on "
                   f"127.0.0.1:{self._live_port}"
                   if running else
                   f"{APP_NAME}{_title_tag()} — starting…"
                   if starting else
                   f"{APP_NAME}{_title_tag()} — stopped")
            self.tray.set_tip(tip[:127])
        try:
            self.root.title(f"{APP_NAME} v{__version__}{_title_tag()} — "
                            f"{'running' if running else
                               'starting…' if starting else 'stopped'}")
        except (tk.TclError, RuntimeError):
            pass
        # settings stay locked while the proxy runs AND while a Start is
        # in flight (a port switch mid-startup would race the apply).
        # Lazy Settings tab: no widgets exist until the tab is built —
        # they are BORN locked when it builds (see _build_settings_tab).
        state = "disabled" if (running or starting) else "normal"
        for w in getattr(self, "set_widgets", []):
            if _set_state(w, state):
                # a ttk.Combobox born 'readonly' must come back readonly:
                # the generic 'normal' state makes it type-in editable,
                # and a stray keystroke in the mode/strategy box was then
                # read unvalidated by the next Start
                if isinstance(w, ttk.Combobox) and state == "normal":
                    _set_state(w, "readonly")
        # DO NOT STEAL THE TAB. This used to run
        #     self.nb.select(0 if running else <current>)
        # on EVERY Start, so the user who was reading the Activity log,
        # Settings or Diagnostics was yanked to the Dashboard the moment
        # the proxy came up. Worse, the log pump treats "not the log tab"
        # as hidden: the pane they were watching stopped rendering, kept
        # the stale count label, and looked frozen while lines piled up in
        # the writer's queue. Starting a proxy is not a reason to change
        # what the user is looking at.
        try:
            if self.nb.index("current") is None:      # no tab at all yet
                self.nb.select(0)
        except (tk.TclError, AttributeError):
            pass

    @staticmethod
    def _log_semantic_tag(msg):
        """Extra color tag for known debug-stream patterns.

        The level tag still decides the colour (it is created later, so it
        wins); this only tints DEBUG/INFO lines so the detail stream stays
        scannable. Patterns are matched on the WHOLE message so a warning
        that merely mentions a resolve still reads as a warning.
        """
        if msg.startswith("DoH "):
            return "doh"
        if msg.startswith("resolve "):
            return "res"
        if ": smart fragment" in msg or "relay closed" in msg or ": attempt " in msg:
            return "dim"
        return None

    # glyph prefixes for warn/error — color alone is invisible to
    # colorblind users, and the on-screen format never carried the level
    _LOG_GLYPH = {"warn": "⚠ ", "error": "✖ "}

    # LINES PER Compare/INSERT BURST, then hand the frame back to Tk.
    _LOG_CHUNK = 60

    def _render_log_entries(self, entries, resume=None):
        """THE one insert path for the on-screen log (pump + filter
        re-render both call it — two independent inserters used to drift).
        Emits '[ts] [glyph]msg' with the level tag, the semantic tag and
        the 🔍 Find highlight.

        SLICED, NEVER ONE BURST: a filter re-render hands this EVERY
        matching entry of the history (thousands). One synchronous loop
        over them held the Tk thread for hundreds of ms - the window
        stopped answering, and Tk's own "not responding" greying is what
        the user saw. The rest is handed to `resume(remaining)` through a
        1 ms timer, so every loop turn inserts at most _LOG_CHUNK lines.

        A TIMER, not after_idle: Tk finishes a turn's idle queue ("the
        interpreter went idle for good") BEFORE the timer floor is even
        reached, so an idle-queued slice can be consumed by the very
        events that started the render; a 1 ms timer is only due once
        those events settled."""
        entries = list(entries)
        # The PUMP passes its own resume: `new_entries` is ALREADY the
        # bounded batch the pump chose (log_render_batch, first-paint cap),
        # so slicing again would hand a slice of a slice back to the very
        # chain that is calling this - the pump chain ended with
        # `_log_render_busy` set, skipped its own re-arm, and froze the
        # pane. Slicing exists for the FILTER re-render (thousands of
        # entries in one go).
        if resume is None and len(entries) > App._LOG_CHUNK:
            rest = entries[App._LOG_CHUNK:]
            entries = entries[:App._LOG_CHUNK]
            resume = self._log_render_rest
            self._log_render_busy = True
            self._log_render_t0 = time.monotonic()
            try:
                # A 1 ms TIMER delivers the slice to the next loop turn:
                # Tk ends a turn's idle queue at "the interpreter went
                # idle for good", so events arriving earlier in the turn
                # (clicks, keys, update()) can consume a Tcl idle callback
                # before it ever runs.
                self.root.after(1, lambda: resume(rest))
            except (tk.TclError, RuntimeError):
                self._log_render_busy = False
                entries = entries + rest        # headless: one pass
            else:
                self._log_render_now(entries)
                return
        try:
            self._log_render_now(entries)
        finally:
            if resume is None:
                self._log_render_busy = False

    def _log_render_rest(self, entries):
        """Continue a sliced re-render (see _render_log_entries)."""
        if getattr(self, "_closing", None) and self._closing.is_set():
            self._log_render_busy = False
            return
        try:
            self._render_log_entries(entries)
        except (tk.TclError, RuntimeError):
            self._log_render_busy = False

    def _log_pump_tail(self, entries, scrolling, resizing, pump_t0):
        """Follow/repack + dirty-flag tail of the log pump.

        Runs at the END of a batch, or the moment a sliced
        render hands its remaining lines to later frames (see
        _render_log_entries) - a per-batch decision, never a
        per-slice one."""
        # follow new lines only when the reader was already at the bottom.
        scrolling = (time.monotonic()
                       - getattr(self, "_log_scroll_at", 0.0)) < 1.5
        try:
            _yv = self.log_text.yview()
            at_bottom = _yv[1] >= 0.98
        except tk.TclError:
            _yv = None
            at_bottom = False
        follow = at_bottom and not scrolling
        if follow:
            try:
                self.log_text.yview_moveto(1.0)
            except tk.TclError:
                pass
            try:
                self.jump_latest.pack_forget()
            except (tk.TclError, AttributeError):
                pass
        else:
            # REUSE the yview read above: a second one cost another Tcl
            # round-trip per tick for the same number.
            try:
                if scrolling or (_yv is not None and _yv[1] < 0.98):
                    self.jump_latest.pack(side="right", padx=(0, 6))
                else:
                    self.jump_latest.pack_forget()
            except (tk.TclError, AttributeError):
                pass
        # THE DIRTY FLAG MUST CLEAR: it was set by every deferral
        # (hidden tab, gesture, animation) and never reset after a
        # successful render, so the pre-draw pass re-ran a FULL log
        # render every 40 ms for the rest of the session — the exact
        # "lag with no new work" users reported.
        if (not entries and not getattr(self, "_log_pending", None)
                and not scrolling and not resizing):
            self._log_dirty = False

        # WALL-CLOCK, not perf_counter: neither clock advances through a
        # suspend, so a log render that was cut in half by sleep reported
        # "3423377 ms" (57 min) of UI lag in the bug report. A sleep is
        # not a slow render: anything above the stall threshold is a
        # suspend, so the measurement is dropped and the sleep path
        # names it instead.
        _pump_ms = (time.perf_counter() - pump_t0) * 1000.0
        if _pump_ms > 5000.0:
            _pump_ms = 0.0
        self._perf_slow("Activity log render", _pump_ms)
        self._note_frame(_pump_ms)
        self._log_frame_cost(_pump_ms)
        # when the batch's render was sliced across frames, the tail
        # already ran (see _log_pump_tail) - nothing left to schedule,
        # unless the slice that would have re-armed us is long gone
        if getattr(self, "_log_render_busy", False):
            _pending = getattr(self, "_log_pending", None)
            if (_pending and (time.monotonic()
                              - getattr(self, "_log_render_t0", 0.0) > 3.0)):
                self.root.after(1, lambda: self._log_pump_rest(
                    list(_pending), revive=True))
                self._log_pending = None
                self._log_render_t0 = time.monotonic()
            return
        _delay = 60 if getattr(self, "_log_pending", None) else 250
        if time.monotonic() < getattr(self, "_log_slow_until", 0.0):
            _delay = 450
        if App._log_pressure(self):
            _delay = max(_delay, 600)
        # ONE OWNER per chain: only book the tick if this pass owns it
        if getattr(self, "_log_pump_after", None) is None:
            self._schedule_log_pump(_delay)

    def _log_pump_rest(self, entries, revive=False):
        """Continue a sliced pump render: same capture, one short batch.

        Lines are APPENDED in order, so each slice may wait for the next
        free frame; the auto-follow decision was already taken by the
        pump that started the render.

        `revive=True` is the DEADLOCK GUARD: `_log_render_busy` is cleared
        only by whoever finishes the last slice, and while it is set the
        pump refuses to arm its timer ("a slice will re-arm us"). If that
        one resume timer is lost - a TclError while arming it, a render
        cut short by a tab switch - NOTHING was left to clear the flag:
        the pump re-scheduled forever, the pending queue never drained,
        the pane stopped updating and the UI read "(Not Responding)" with
        a stack inside _log_pump_tail. A stale flag now revives the chain
        from the capped slack with the entries the pump already holds.
        """
        if revive and entries and (time.monotonic()
                                   - getattr(self, "_log_render_t0", 0.0) > 3.0):
            self._log_render_busy = False
            try:
                self.log.warn("The Activity log render stalled - resumed "
                              "its remaining lines.")
            except Exception:      # noqa: BLE001 - decoration only
                pass
        if getattr(self, "_closing", None) and self._closing.is_set():
            self._log_render_busy = False
            return
        try:
            _normal = str(self.log_text.cget("state")) != "normal"
            if _normal:
                _set_state(self.log_text, "normal")
            self._render_log_entries(entries, resume=self._log_pump_rest)
            _set_state(self.log_text, "disabled")
        except (tk.TclError, AttributeError, RuntimeError):
            self._log_render_busy = False
            try:
                _set_state(self.log_text, "disabled")
            except tk.TclError:
                pass

    def _log_render_now(self, entries):
        """Insert `entries` (an already sized chunk) into the live pane.

        The batch is folded into per-tag RUNS before Tk sees it: the old
        path inserted each line in pieces (timestamp, then the message, and
        for a search hit three more spans), so a 120-line batch paid ~250
        Text.insert round-trips that all marked the same widget dirty -
        measured 12x the layout cost of one batched insert for identical
        pixels. Runs keep the exact same text and the exact same tags."""
        q = getattr(self, "_log_query", "")
        runs = []          # [[tags, [text, ...]], ...]

        def push(tags, text):
            if runs and runs[-1][0] == tags:
                runs[-1][1].append(text)
            else:
                runs.append([tags, [text]])

        # HOIST THE LOOKUPS: _log_semantic_tag and the glyph table are
        # attributes/methods, so the old loop paid two attribute lookups per
        # line on the UI thread for a constant dictionary each time. A busy
        # batch (log_render_batch can be a few hundred lines) paid it a few
        # hundred times per pump tick - one of the "Activity log render took
        # 206 ms" frames this machine measured.
        _sem = self._log_semantic_tag
        _glyph = self._LOG_GLYPH
        _q = str(q or "")
        for level, ts, msg, _date in entries:
            glyph = _glyph.get(level, "")
            extra = _sem(msg)
            tags = (level, extra) if extra else (level,)
            body = f"{glyph or ''}{msg}\n"
            push(("ts",), f"[{ts}] ")
            if _q:
                low = str(msg).lower()
                # some Unicode lowercases to a DIFFERENT length ('Ä°' ->
                # 'iÌ‡'): positions found in `low` would slice `msg`
                # incorrectly, so such a line renders unhighlighted
                hit = low.find(_q) if len(low) == len(msg) else -1
                if hit >= 0:
                    # the FIRST hit carries the highlight: marking every
                    # occurrence made dense lines unreadable
                    push(tags, msg[:hit])
                    push(("hit",), msg[hit:hit + len(_q)])
                    push(tags, msg[hit + len(_q):] + "\n")
                    continue
            push(tags, body)
        for tags, parts in runs:
            self.log_text.insert("end", "".join(parts), tags)

    def _update_log_count(self):
        try:
            # 'Everything' + no search: visible == total — skip the
            # full-history scan (up to log_buffer entries x lower()+find
            # per pump tick; the common view paid it 4/s for nothing)
            _suffix = (" · busy — newest only"
                       if App._log_pressure(self) else "")
            if self._log_min_rank == 0 and not getattr(self, "_log_query", ""):
                total = len(self._log_all)
                self.log_count_lbl.configure(
                    text=f"{total:,} of {total:,} lines{_suffix}")
                return
            visible = sum(1 for level, _ts, msg, _d in self._log_all
                          if self._log_entry_visible(level, msg))
            self.log_count_lbl.configure(
                text=f"{visible:,} of {len(self._log_all):,} lines{_suffix}")
        except (tk.TclError, AttributeError):
            pass

    def _show_log_menu(self, event):
        try:
            # remember the clicked line so 'Copy line' copies THAT one
            self._log_menu_line = self._log_line_at(event.y)
            self._log_menu_site = _site_in_log_line(self._log_menu_line) or ""
            entry_state = ("normal" if self._log_menu_site else "disabled")
            # index 0 is the Exclude COMMAND; index 1 is the separator.
            # Configuring -state on a separator raises TclError, which was
            # the right-click "unknown option -state" storm.
            try:
                self.log_menu.entryconfigure(
                    0, state=entry_state,
                    label=("Exclude " + self._log_menu_site
                           + " (goes direct)"
                           if self._log_menu_site else
                           "Exclude this site (goes direct)"))
            except tk.TclError:
                pass
            self.log_menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                self.log_menu.grab_release()
            except Exception:      # noqa: BLE001
                pass
        return "break"

    def _exclude_from_log(self):
        """One-click HUMAN-VERIFICATION escape hatch: a site stuck on a
        'verify you are human' loop, one that detects the proxy, or one
        the network keeps killing gets excluded — its traffic goes
        DIRECT from the browser (the site then sees the plain
        Wi-Fi/Ethernet connection: no HookIP proxy, no fragmentation,
        no rewritten DNS). Works while the proxy is RUNNING: the tunnel
        reads cfg.excluded live and the system proxy is re-applied so
        the PAC/manual bypass sends the site outside HookIP."""
        site = getattr(self, "_log_menu_site", "")
        if not site:
            return
        # lazy Settings tab: the exclusion box may not exist yet — build it
        try:
            self._ensure_settings_built()
        except Exception:   # noqa: BLE001 — fall through to the guard below
            pass
        if getattr(self, "excl_text", None) is None:
            self.log.error("Could not open the exclusions editor — open the "
                           "Settings tab once and try again.")
            return
        pats = self._parse_excluded()
        # USE THE REAL MATCHER: the old exact/suffix check missed a
        # wildcard already covering the site (*.example.com, exam?le.com,
        # a built-in DIRECT host) and appended a redundant exact entry.
        try:
            from .proxy import is_excluded as _is_excluded
            _already = _is_excluded(site, pats)
        except Exception:      # noqa: BLE001 — fallback check
            _already = (site in pats or any(
                p == site or p.endswith("." + site)
                or site.endswith("." + p) for p in pats))
        if _already:
            self.log.info(f"{site} is already excluded — its traffic never "
                          "went through HookIP.")
            return
        current = self.excl_text.get("1.0", "end").rstrip("\n")
        self.excl_text.delete("1.0", "end")
        self.excl_text.insert("1.0",
                              (current + "\n" if current else "") + site)
        # cfg is the LIVE truth for the tunnel side (is_excluded reads it
        # per connection); the widget keeps the UI and the next save sane
        self.cfg.excluded = self._parse_excluded()
        _cnt = getattr(self, "_update_excl_count", None)
        if _cnt is not None:
            _cnt()
        self._cfg_save()
        self.log.ok(
            f"{site} excluded — its traffic now goes DIRECT from the "
            "browser (no HookIP, no fragmentation, no rewritten DNS): "
            "the site sees your plain Wi-Fi/Ethernet connection. Undo "
            "anytime in Settings → Excluded domains.")
        notify.notify("HookIP — site goes direct",
                      f"{site} is excluded: it sees a plain connection "
                      "without HookIP.", expiration_min=10)
        if self.running:
            # the system-proxy side must ALSO send the site outside
            # HookIP (PAC bypass entry / manual ProxyOverride) — the same
            # re-apply the drift repair uses, restricted-mode aware
            restricted = bool(str(getattr(self.cfg, "upstream_proxy", "")
                                  or "").strip())
            try:
                self._apply_proxy_settings(
                    self.cfg,
                    bypass=None if restricted else self.cfg.excluded,
                    fresh=False)   # mid-session: keep the stored original
                self.log.ok(
                    "System proxy re-applied so the site leaves HookIP "
                    "at the Windows level too.")
            except winproxy.BackupError as exc:
                self._handle_backup_error(exc)
            except OSError as exc:
                self.log.warn(
                    f"Could not re-apply the system proxy for the new "
                    f"exclusion: {exc} — it still applies to the tunnel "
                    "side (per-connection); re-apply at the next Start.")
        if self.running and getattr(self.cfg, "env_proxy", False):
            # CLI-tool routing must learn the new exclusion TOO: the env
            # NO_PROXY kept the OLD list, so the newly excluded site was
            # still fragmented through HookIP for git/curl/pip until the
            # next Start (browsers went direct, CLI tools did not — the
            # exact two-verdicts disagreement this feature exists to
            # prevent). Value-safe: HookIP's own entries are provably
            # ours, the write refreshes all three and re-broadcasts.
            try:
                ok, detail = winproxy.set_user_env_proxy(
                    self.cfg.port, excluded=_cli_env_excluded(self.cfg),
                    system_bypass=winproxy.env_system_bypass())
                if ok:
                    self.log.info(
                        f"CLI-tool routing updated too ({detail}).")
            except Exception as exc:      # noqa: BLE001 — never break the exclude flow
                self.log.warn(
                    f"Could not update the CLI-tool NO_PROXY list: {exc} "
                    "— it refreshes at the next Start.")

    def _log_line_at(self, y):
        try:
            idx = self.log_text.index(f"@{self.log_text.winfo_width() - 4},{y}")
            return self.log_text.get(f"{idx} linestart", f"{idx} lineend")
        except tk.TclError:
            return ""

    def _copy_log_line(self):
        # the menu opens on the clicked line — remember it from the event
        line = getattr(self, "_log_menu_line", "")
        self.root.clipboard_clear()
        self.root.clipboard_append(line)

    def _copy_text_ui(self, text, ok_msg):
        """Copy text without ever blocking the Tk main thread.

        Tk clipboard_clear/append retries OpenClipboard synchronously; a
        browser or clipboard manager holding it froze the whole window for
        seconds (the "Copy all freezes" report). On the real Windows root,
        write through the native helper on a worker; test/duck-typed roots
        keep the old Tk path.
        """
        if os.name == "nt" and hasattr(self.root, "tk"):
            def _work():
                try:
                    if _clipboard.set_text(text):
                        self.log.info(ok_msg)
                    else:
                        self.log.warn(
                            "Clipboard is busy — another program is holding "
                            "it. Try Copy again, or use Save log…")
                except Exception:   # noqa: BLE001 — background best effort
                    pass
            threading.Thread(target=_work, name="hookip-clipboard",
                             daemon=True).start()
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.log.info(ok_msg)

    def _copy_log_shown(self):
        _t = time.perf_counter()
        text = self.log_text.get("1.0", "end-1c")
        self._perf_slow("Copy-shown text build",
                        (time.perf_counter() - _t) * 1000.0)
        self._copy_text_ui(text, "Shown log copied to clipboard.")

    def _log_entry_visible(self, level, msg):
        """One place decides what the on-screen log shows: the 'Show'
        importance filter AND the 🔍 Find box (live substring match)."""
        if logutil.LEVEL_RANK.get(level, 1) < self._log_min_rank:
            return False
        q = getattr(self, "_log_query", "")
        return not q or q in str(msg).lower()

    @staticmethod
    def _status_listening(app):
        """True when the LOCAL listener is actually up."""
        proxy = getattr(app, "proxy", None)
        return bool(proxy is not None and getattr(proxy, "running", False))

    def _status_upstream_label(self):
        """host:port of the network proxy HookIP chains through, or "".

        CREDENTIALS NEVER APPEAR: the Settings field may hold
        user:pass@host, and the status bar is visible in screenshots and
        bug reports - only the address is shown."""
        _cfg = getattr(self, "cfg", None)
        raw = str(getattr(_cfg, "upstream_proxy", "") or "").strip()
        if not raw:
            return ""
        try:
            from .proxy import _upstream_target
            host, port = _upstream_target(raw)
        except Exception:      # noqa: BLE001 - cosmetic only
            return ""
        return f"{host}:{port}" if host else ""

    def _status_proxy_click(self):
        """Status-bar proxy segment: same action as the Start/Stop button.

        Uses the SAME handlers (start_proxy / stop_proxy) so the status
        bar can never drift into a second, half-implemented start path.
        The click follows the LISTENER, not the `running` flag: a lost
        listener (flag set, nothing listening) used to STOP on click -
        the opposite of what the label told the user.
        Best effort: a headless/duck-typed App without them does nothing."""
        try:
            if App._status_listening(self):
                self.stop_proxy()
            elif getattr(self, "_starting", False):
                try:
                    self.log.debug("Start already in progress - "
                                   "ignoring the status-bar click.")
                except Exception:      # noqa: BLE001
                    pass
            elif getattr(self, "running", False):
                # DEAD-LISTENER REPAIR: the label says "not listening - "
                # press Start", but start_proxy() returns immediately while
                # the running flag is set - the click did NOTHING, and the
                # only way back was Stop then Start. Do what the label
                # promises: a full stop/start.
                _lg = getattr(self, "log", None)
                if _lg is not None:
                    try:
                        _lg.warn("Proxy is marked running but nothing is "
                                 "listening - restarting it now.")
                    except Exception:      # noqa: BLE001
                        pass
                self.stop_proxy()
                try:
                    self.root.after(120, self.start_proxy)
                except (tk.TclError, AttributeError, RuntimeError):
                    self.start_proxy()
            else:
                self.start_proxy()
        except Exception as exc:       # noqa: BLE001 - a click must not crash
            try:
                self.log.error("Status-bar start/stop failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:          # noqa: BLE001
                pass

    def _status_state_text(self):
        """(text, colour) for the proxy segment of the status bar.

        Never lies, and every state looks DIFFERENT:
          ● Proxy: on 127.0.0.1:8890 [· via proxy.lan:8080]  (listening)
          ◌ Proxy: starting…                                 (in flight)
          ⚠ Proxy: not listening - press Start              (flag set,
                                                            nothing up)
          ○ Proxy: stopped

        The port is the LIVE one (a bind fallback moves it away from the
        configured number) and the chained network proxy is named so a
        restricted network is visible without opening Settings.
        """
        try:
            port = getattr(self, "_live_port", None) or self.cfg.port
        except (AttributeError, TypeError):
            port = getattr(self, "_live_port", None) or 8890
        if App._status_listening(self):
            txt = f"● Proxy: on 127.0.0.1:{port}"
            try:
                _up = App._status_upstream_label(self)
            except Exception:      # noqa: BLE001 - cosmetic only
                _up = ""
            # NARROW WINDOW: an extra suffix is the first thing that may
            # go - it used to squeeze the right-packed warning/error
            # counters (the clickable part) off the bar.
            try:
                _narrow = int(self.root.winfo_width()) < 900
            except (tk.TclError, AttributeError, ValueError):
                _narrow = False
            if _up and not _narrow:
                txt += f" · via {_up}"
            # LINK TYPE (Wi-Fi vs cable): names what the traffic actually
            # rides on. Only when nothing longer is already shown.
            _link = getattr(self, "_link_kind", "")
            if _link and _link != "Unknown" and not _narrow and not _up:
                txt += f" · {_link}"
            return (txt, OK)
        if getattr(self, "_starting", False):
            return ("◌ Proxy: starting…", WARN)
        if getattr(self, "running", False):
            # the flag says running but nothing listens (listener died,
            # port stolen, crash in the server thread). Saying "starting"
            # forever hid that. The click does a full restart, so the label
            # says that instead of "press Start" (which start_proxy()
            # ignores while the running flag is still set).
            return ("⚠ Proxy: not listening — click to restart", ERR)
        return ("○ Proxy: stopped", MUTED)

    def _status_visible(self):
        """True when the status bar can be seen (window mapped and not
        iconified). A HIDDEN window must not pay for label layout work."""
        try:
            if self.root.state() != "normal":
                return False
            return bool(self.root.winfo_viewable())
        except (tk.TclError, AttributeError, ValueError):
            return True          # headless/duck-typed: assume visible

    def _status_traffic(self, text):
        """Place/hide the optional traffic segment (redraw-aware).

        Redraw rules this obeys (see CLAUDE.md rule 11):
        - no `pack`/`pack_forget` → no re-layout while the window is
          being dragged, resized, animated or hidden — those only update
          the stored text and the next visible tick applies it;
        - below 840 px the traffic segment is dropped instead of squeezing
          the right-packed counters; it returns when the window grows;
        - the mapped/unmapped state is remembered in `_status_traffic_on`
          so a tick is a no-op when nothing changed."""
        lbl = getattr(self, "traffic_stat", None)
        if lbl is None:
            return
        try:
            wide = int(self.root.winfo_width()) >= 840
        except (tk.TclError, AttributeError, ValueError):
            wide = True
        if wide and text and str(lbl.cget("text")) != text:
            try:
                lbl.configure(text=text)
            except (tk.TclError, AttributeError):
                return
        want_on = bool(wide and text)
        # RELEASE TIME, NOT HIDE TIME: while there is LESS to show (fewer
        # columns when the bar narrows, or no traffic text at all) let it
        # go without the drag/hidden/starting guards. The old deferral
        # left the traffic text floating in the middle of the bar for the
        # whole stretch it was skipped, and only _statusbar_reflow - which
        # runs on idle moments - ever caught up.
        if not want_on:
            try:
                shown = bool(lbl.winfo_ismapped())
            except (tk.TclError, AttributeError):
                shown = bool(getattr(self, "_status_traffic_on", False))
            if shown:
                try:
                    lbl.pack_forget()
                except (tk.TclError, AttributeError):
                    pass
            self._status_traffic_on = False
            return
        # compare against the TRACKED state, and against what Tk says when
        # the store is missing (headless tests build no traffic label state)
        try:
            shown = bool(lbl.winfo_ismapped())
        except (tk.TclError, AttributeError):
            shown = bool(getattr(self, "_status_traffic_on", False))
        if want_on == shown:
            self._status_traffic_on = want_on
            return
        if not self._status_visible():
            # remembered, applied by the next visible tick (no layout work
            # while hidden)
            self._status_traffic_on = want_on
            return
        _now = time.monotonic()
        if (_now < getattr(self, "_resize_until", 0.0)
                or _now < getattr(self, "_move_until", 0.0)
                or getattr(self, "_starting", False)
                or App._animating(self)):
            # DEFER: a pack here re-lays out the whole bar. The "starting"
            # latch belongs in this list - a Start paints a status text of
            # a different length, and a pack during that window landed in
            # the same frozen stretch the staged start just fixed.
            return
        try:
            if want_on:
                lbl.pack(side="left", padx=(14, 0))
            else:
                lbl.pack_forget()
            self._status_traffic_on = want_on
        except (tk.TclError, AttributeError):
            pass

    def _status_refresh_now(self):
        """Run the status-bar body ONCE, immediately (state transitions).

        The tick owns the labels, and it runs every 1.5 s; a Start or Stop
        that changed the pill state used to leave the proxy segment saying
        the OLD thing until the next tick. This runs the same body without
        arming a second timer (rule 11: one timer per view).
        """
        tick = getattr(self, "_statusbar_tick", None)
        if tick is None:
            return
        # ONE PASS PER CHANGE BURST: a start-up alone calls this from the
        # pill reflow, the logger hook and the drift repair. Each pass reads
        # four label texts and may configure three of them; a 250 ms window
        # turns the burst into ONE canonical repaint, and the pending
        # periodic tick still corrects anything that changes later.
        now = time.monotonic()
        if now - getattr(self, "_status_inline_at", 0.0) < 0.25:
            return
        self._status_inline_at = now
        prev = getattr(self, "_status_inline", False)
        self._status_inline = True
        try:
            tick()
        finally:
            self._status_inline = prev

    def _statusbar_tick(self):
        """Refresh the status bar (cheap, 1.5 s).

        Reads Log.counts() and Stats.totals() (locked integers), not the
        log buffer: a long session can hold thousands of lines and this
        must never scan them. Only CHANGED text touches the labels.

        The body is wrapped: an unexpected exception used to escape the
        method BEFORE the re-arm, freezing the bar for the rest of the
        session with no error anywhere. The re-arm is now unconditional."""
        try:
            try:
                warn, err = self.log.counts()
            except (AttributeError, OSError):
                warn, err = 0, 0
            try:
                _tot, active, up, down = self.stats.totals()[:4]
            except (AttributeError, OSError, TypeError, ValueError):
                active = up = down = 0
            _st_text, _st_color = self._status_state_text()
            # THROUGHPUT, NOT JUST TOTALS: the bar carried the session
            # totals only, so the one number a user watches while something
            # downloads (the rate RIGHT NOW) lived in the spark line only.
            # The last stats sample is that rate; the totals stay visible
            # as Σ (and fully in the tooltip).
            try:
                # LAST SAMPLE ONLY (one 3-tuple, no list copy of the 720
                # values): identical text, far less work per tick
                _u_rate, _d_rate, _rate_seq = self.stats.sample_rate(
                    getattr(self, "_rate_seq_seen", None))
                self._rate_seq_seen = _rate_seq
            except (AttributeError, OSError, TypeError, ValueError):
                _u_rate = _d_rate = 0.0
            _tr_text = (f"{active:,} open · ↓{self._fmt_bytes(_d_rate)}/s "
                        f"Σ↑{self._fmt_bytes(up)}")
            self._pending_status_traffic = _tr_text
            _visible = self._status_visible()
            if not _visible:
                # HIDDEN/minimized: the counters cannot be seen, so do not
                # touch the labels (a configure on an unmapped bar still
                # costs a Tk round-trip); the next visible tick applies it.
                self._status_last = None
            elif (warn, err, _tr_text, _st_text, _st_color) != getattr(
                    self, "_status_last", None):
                _prev = getattr(self, "_status_last", None) or (None,) * 5
                self._status_last = (warn, err, _tr_text, _st_text, _st_color)
                # ONLY WHAT CHANGED: the traffic counter changes on almost
                # every tick, so configuring all three labels re-laid-out
                # the proxy/warn/error text 40 times a minute for nothing.
                try:
                    if (_st_text, _st_color) != (_prev[3], _prev[4]):
                        self.proxy_stat.configure(text=_st_text,
                                                  fg=_st_color)
                    if _prev[0] != warn:
                        self.warn_stat.configure(
                            text=f"Warnings {warn}",
                            fg=WARN if warn else MUTED)
                    if _prev[1] != err:
                        self.err_stat.configure(
                            text=f"Errors {err}",
                            fg=ERR if err else MUTED)
                except (tk.TclError, AttributeError):
                    pass
            if _visible:
                self._status_traffic(_tr_text)
                # the tooltip carries what the one-line segment cannot: the
                # exact numbers (rates plus both session totals)
                try:
                    _tip = getattr(self, "traffic_stat_tip", None)
                    _new_tip = (f"{active:,} open connections.\n"
                                f"Now: ↓{self._fmt_bytes(_d_rate)}/s "
                                f"↑{self._fmt_bytes(_u_rate)}/s\n"
                                f"Session: ↑{self._fmt_bytes(up)} · "
                                f"↓{self._fmt_bytes(down)}\n"
                                "Click to open the Activity log.")
                    if _tip is not None and getattr(_tip, "text", "") != _new_tip:
                        _tip.text = _new_tip
                except (AttributeError, tk.TclError):
                    pass
        except Exception as exc:       # noqa: BLE001 - never lose the tick
            try:
                self.log.debug("Status bar refresh failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:          # noqa: BLE001
                pass
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if getattr(self, "_status_inline", False):
            # called from _status_refresh_now(): the pending periodic timer is
            # still armed, so arming another would stack timers (rule 11)
            return
        try:
            self.root.after(1500, self._statusbar_tick)
        except (tk.TclError, RuntimeError):
            return

    @staticmethod
    def _statusbar_reflow(app):
        """Re-apply the deferred traffic-segment state on a quiet moment.

        Called from the idle repaint paths (resize/move settle, present,
        post-animation) instead of running inside them: packing a widget
        mid-gesture is exactly the re-layout that made the bar stutter.
        Static so duck-typed test Apps (no status bar) can call it via the
        class without an AttributeError."""
        if getattr(app, "_closing", None) and app._closing.is_set():
            return
        reflow = getattr(app, "_status_traffic", None)
        text = getattr(app, "_pending_status_traffic", None)
        if text is None or reflow is None:
            return
        if getattr(app, "_starting", False):
            # still starting: the deferred pack belongs to the next quiet
            # moment, not to this one
            return
        try:
            reflow(text)
        except Exception:      # noqa: BLE001 - cosmetic only
            pass

    def _show_status_log(self, level_name, _tries=0):
        """Open the Activity log filtered to the clicked severity."""
        try:
            tab = None
            for t in self.nb.tabs():
                if str(self.nb.tab(t, "text")).strip().startswith("Activity"):
                    tab = t
                    break
            if tab is None:
                return
            if self.nb.select() != tab:
                self.nb.select(tab)
        except (tk.TclError, RuntimeError, AttributeError):
            return
        # the tab (and its combobox) may still be building on this tick
        if (not hasattr(self, "log_filter")
                and _tries < 12):
            try:
                self.root.after(
                    80, lambda: self._show_status_log(level_name, _tries + 1))
            except (tk.TclError, RuntimeError):
                pass
            return
        try:
            self.log_filter.set(level_name)
            self._apply_log_filter()
        except (tk.TclError, RuntimeError, AttributeError):
            pass

    def _jump_to_latest(self):
        # vertical-only (see _pump_log): see("end") with wrap="none" also
        # scrolls horizontally and can land the viewport in blank space
        try:
            self._log_scroll_at = 0.0     # user asked to follow — clear grace
            self.log_text.yview_moveto(1.0)
        except tk.TclError:
            pass
        self.jump_latest.pack_forget()

    # ONE EXPLORER PER FOLDER PER SESSION, AND NEVER TWICE PER SECOND:
    # every press used to spawn a new explorer.exe, and Windows opens a new
    # WINDOW each time. A user hitting a UI glitch (a lagging button that
    # looks unresponsive) ended up with dozens of identical windows and as
    # many explorer processes. Re-pressing now re-uses the existing window.
    _FOLDER_OPEN_MIN_GAP = 1.0

    def _reveal_folder(self, path, what):
        """Open `path` in Explorer once; a re-press inside the debounce
        window says so instead of stacking another identical window."""
        key = os.path.normcase(os.path.abspath(os.fspath(path)))
        opened = getattr(self, "_folder_open", None)
        if not isinstance(opened, dict):
            opened = self._folder_open = {}
        now = time.monotonic()
        last = opened.get(key)
        if last is not None and now - last < App._FOLDER_OPEN_MIN_GAP:
            self.log.info(f"{what} is already open - re-used the window.")
            return
        opened[key] = now
        try:
            os.makedirs(os.fspath(path), exist_ok=True)
            # CREATE_NO_WINDOW: without it a onefile (windowed) parent
            # spawns a visible console for the shell while Explorer
            # opens the folder - a black window flashing on every press.
            subprocess.Popen(f'explorer "{os.fspath(path)}"',
                             shell=True, creationflags=0x08000000)
            self.log.info(f"Opened the {what}: {path}")
        except OSError as exc:
            opened.pop(key, None)          # let the user retry immediately
            self.log.error(f"Could not open the {what}: {exc}")

    def _open_data_folder(self):
        """Reveal the per-user data root (settings/logs/keystore).

        The folder is ordinary per-user data under %LOCALAPPDATA%: the
        user can read and back it up without admin. Encrypted files stay
        encrypted; this only opens the location."""
        self._reveal_folder(_APP_DIR, "data folder")

    def _open_log_folder(self):
        self._reveal_folder(self._log_dir, "logs folder")

    def _schedule_log_pump(self, delay):
        """Single-flight log pump: tab switches, resize settles and direct
        builds used to add another self-scheduling pump chain each time.
        Over hours that multiplied Text layout ticks (the long-run lag)."""
        aid = getattr(self, "_log_pump_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError, RuntimeError):
                pass
            self._log_pump_after = None
        try:
            self._log_pump_after = self.root.after(
                delay, lambda: self._pump_log(True))
            # WHEN it fires (wall clock), so a short pending wake can be
            # told apart from a scheduled sleep.
            self._log_pump_due = time.monotonic() + max(0, int(delay)) / 1000.0
        except (tk.TclError, RuntimeError):
            self._log_pump_due = 0.0
            pass

    _LOG_PUMP_POLL_S = 0.15          # watchdog: the shared tick's cadence
    _LOG_PUMP_STALL_S = 2.5          # no pump for this long = a lost timer

    def _pump_log_watchdog(self):
        """RE-ARM THE LOG PUMP when its chain died - from inside the TICK.

        The pump re-schedules itself, so it inherits one flaw of every
        self-scheduled chain: lose ONE timer (an exception between the
        work and the re-arm, a cancel from a tab switch, a render that
        handed its rest to a callback which never ran) and the log is
        frozen for the rest of the session. This check runs on the shared
        150 ms tick (it used to be a second self-perpetuating chain - two
        wake-ups every 250 ms to check a timestamp) and never trusts the
        chain: a pump that has not run for _LOG_PUMP_STALL_S is
        resurrected here. A SLEEPING idle pump is left alone.
        """
        try:
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            now = time.monotonic()
            last = getattr(self, "_log_pump_last", 0.0)
            if not last:
                return          # never ran yet: start-up schedules it
            armed = getattr(self, "_log_pump_after", None)
            if armed is not None:
                return
            if (now - last) <= App._LOG_PUMP_STALL_S:
                return
            if self._log_pump_asleep():
                self._schedule_log_pump(App._LOG_PUMP_SLEEP_MS)
                return
            self._log_render_busy = False
            self._log_render_t0 = 0.0
            self.log.warn("The Activity log pump stopped - restarted it.")
            self._schedule_log_pump(30)
        except (tk.TclError, RuntimeError, AttributeError):
            return

    def _pump_log(self, _from_timer=False):
        self._log_pump_after = None
        self._log_pump_last = time.monotonic()
        # the pending wake was just consumed (see _log_wake)
        self._log_wake_pending = False
        _pump_t0 = time.perf_counter()
        self._log_pump_inflight = True
        try:
            # the SLEEP GATE belongs to the TIMER path only: a direct call
            # (tab shown, settle, a caller that knows there is work) must
            # always render
            if _from_timer and self._log_pump_asleep():
                # RE-ARM LAZILY. Returning without arming anything let the
                # body's own 250 ms cadence keep the chain alive, so "idle
                # sleep" never lasted longer than a single pass: measured
                # with the proxy RUNNING and the log tab hidden, 18 timer
                # entries in 3 s that rendered NOTHING.
                self._schedule_log_sleep()
                return
            self._pump_log_body(_pump_t0)
        finally:
            self._log_pump_inflight = False

    def _schedule_log_sleep(self, delay=None):
        """Arm the pump for an IDLE wait, unless a wake is already pending.

        Two rules, both learned by measuring:
          * a pending WAKE (anything under _LOG_PUMP_SLEEP_MS) must not be
            pushed back to a full sleep, or a burst of writes - one every
            few hundred ms, exactly what a proxy produces - would be answered
            with a 1.5 s delay and the log would look frozen while it runs;
          * the lazy re-arm uses this same 1.5 s, so the idle chain does not
            wake four times a second to find an empty queue.
        """
        _d = App._LOG_PUMP_SLEEP_MS if delay is None else int(delay)
        aid = getattr(self, "_log_pump_after", None)
        if aid is not None and _d >= App._LOG_PUMP_SLEEP_MS:
            # ASK THE PENDING TIMER ITSELF, not a mirror of it: a wake
            # scheduled as 0/10/30 ms counts as "already covered", and
            # raising it back to a full sleep is exactly how a proxy that
            # writes every few hundred ms produced a frozen-looking log.
            # Any earlier deadline therefore wins and this becomes a no-op.
            try:
                _pending = self.root.tk.call(
                    "after", "info", aid)
                _ms = max(0, int(str(_pending).split()[1]))
            except (tk.TclError, ValueError, IndexError, TypeError):
                _ms = -1
            if 0 <= _ms < App._LOG_PUMP_SLEEP_MS:
                return
        self._schedule_log_pump(_d)

    def _log_pump_asleep(self):
        """True when the TIMER may skip this pass (nothing to render).

        A STOPPED session used to run a full pump pass every 250 ms just to
        find an empty queue (measured: 7 passes in 2 s of idle). While the
        proxy is stopped and nothing is queued or waiting for its next
        slice, the pump sleeps; a log write wakes it through Log.on_write.

        THE HIDDEN TAB IS CHECKED FIRST, AND REGARDLESS OF `running`.
        This used to start with `if running: return False`, so the moment the
        proxy started, a HIDDEN Activity log re-ran every 250 ms - and the
        "long-session pressure" mode then rebuilt the whole Text widget
        (3000+ insert calls) about every 2.5 s even while the dashboard was
        the visible tab. That periodic full re-render is the lag that is
        felt while dragging or resizing with the proxy running: the drag
        defers the paint, the pressure mode ignores the deferral, and the
        user sees a stall every couple of seconds. A hidden view genuinely
        needs no cadence - showing the tab pumps immediately, and a log
        write wakes the pump through on_write.
        """
        try:
            if str(self.nb.select()) != str(getattr(self, "_log_tab", "")):
                return True
        except (tk.TclError, AttributeError):
            pass
        if getattr(self, "running", False):
            # RUNNING IS NOT A REASON TO RENDER: a HIDDEN log has nobody to
            # paint for, and this early-out used to say otherwise, so a live
            # proxy kept a hidden Activity log on its fast cadence.
            # THE TAB IS VISIBLE HERE (the check above already returned for
            # a hidden one), so this pass is NEVER skipped. This branch used
            # to end with `return not has_pending()`: the moment the queue
            # drained - i.e. almost always, since the pump IS the thing that
            # drains it - the gate answered "asleep" and the timer stopped
            # asking. A visible log caught mid-drain then waited on a wake
            # that had already been consumed, and the pane sat empty or
            # stale for the whole session: the "shows empty everything"
            # report. A visible log with a running proxy always ticks; the
            # cadence (and the idle back-off further down) keeps it cheap.
            return False
        # AN UPLOAD IS HEAVY WORK ON THE UI THREAD TOO: every line the
        # sender logs is a Text insert, and the user reported exactly this
        # ("sending a bug report while dragging makes it lag"). Keep queuing
        # and repaint in one batch when the POST is done.
        if App._upload_live(self):
            return False
        if getattr(self, "_log_pending", None):
            return False
        if getattr(self, "_log_render_busy", False):
            return False
        log = getattr(self, "log", None)
        if log is None:
            return False
        try:
            return not log.has_pending()
        except AttributeError:      # duck-typed test log
            return False

    def _pump_log_body(self, _pump_t0):
        try:
            # lazy tabs: the pump is scheduled with the log tab, but a
            # user click can open Settings BEFORE 400 ms — the tab was
            # built, the pump was not yet... either way, no widget = just
            # re-schedule (entries keep buffering in Log._buf)
            if getattr(self, "log_text", None) is None:
                self._schedule_log_pump(
                    60 if getattr(self, "_log_pending", None) else 250)
                return
            if App._animating(self):
                self._log_dirty = True
                self._schedule_log_pump(120)
                return

            # SCROLL-FIRST (the sticky-scrollbar fix): while a wheel or
            # scrollbar gesture is active, NEVER insert/delete in the Text
            # — every mutation forces a full layout pass, which is what
            # made dragging the scrollbar feel laggy. Entries still move
            # into the bounded history and a pending queue (the session
            # file keeps everything); the next tick after the gesture
            # renders them in ONE batch.
            try:
                _log_visible = (self.nb.select()
                                == getattr(self, "_log_tab", ""))
            except (tk.TclError, AttributeError, RuntimeError):
                _log_visible = True
            if str(self.log_text.cget("state")) == "normal":
                # A PANE LEFT EDITABLE IS A HARD HANG, NOT A GLITCH: an
                # exception between _set_state(normal) and its restore (a
                # BaseException such as a MemoryError, or a stuck
                # re-render) leaves the Text editable, and the next
                # keystroke or insert inside its own layout recursion
                # blocks the Tk interpreter for good - the window then
                # reads "(Not Responding)" and never recovers. The log
                # pane has exactly one legitimate editable window (the
                # render below), so a pump that meets it editable
                # restores it.
                try:
                    _set_state(self.log_text, "disabled")
                    self.log.warn("Log pane was left editable - restored "
                                  "the read-only state (a render was "
                                  "interrupted).")
                except tk.TclError:
                    pass
            scrolling = (time.monotonic()
                         - getattr(self, "_log_scroll_at", 0.0)) < 1.5
            _now_log = time.monotonic()
            resizing = (_now_log < getattr(self, "_resize_until", 0.0)
                        or _now_log < getattr(self, "_move_until", 0.0))
            entries = self.log.drain()
            if entries:
                self._log_all.extend(entries)
                buf_cap = profile().log_buffer
                if len(self._log_all) > buf_cap:
                    self._log_all = self._log_all[-buf_cap:]
            if not _log_visible:
                if entries:
                    pending = getattr(self, "_log_pending", None) or []
                    merged = pending + entries
                    self._log_pending = merged[-App._LOG_SCREEN_MAX:]
                    self._log_dirty = True
                    self._pre_apply_tries = 0
                # a hidden log with nothing waiting sleeps: showing the tab
                # pumps immediately, and a write wakes the pump itself
                self._schedule_log_pump(
                    App._LOG_PUMP_SLEEP_MS if not entries else 250)
                return
            # SCROLL-FIRST / RESIZE-FIRST: while a wheel/scrollbar gesture or
            # an active window drag is happening, queue instead of mutating
            # the Text (every insert forces a layout pass).
            if scrolling or resizing:
                if entries:
                    pending = getattr(self, "_log_pending", None)
                    if pending:
                        entries = pending + entries
                    cap = (900 if App._log_pressure(self)
                           else App._LOG_SCREEN_MAX)
                    self._log_pending = entries[-cap:] if len(entries) > cap \
                        else entries
                    self._log_dirty = True
                    self._pre_apply_tries = 0
                self._schedule_log_pump(80 if resizing else 120)
                return
            pending = getattr(self, "_log_pending", None)
            if pending:
                entries = pending + entries
                self._log_pending = []
            if entries:
                new_entries = [e for e in entries
                               if self._log_entry_visible(e[0], e[2])]
                # RENDER BUDGET: a scroll gesture can leave thousands of
                # queued lines. Inserting them all in one tick froze the UI
                # right when the reader released the scrollbar.
                batch_cap = max(1, int(getattr(profile(),
                                                  "log_render_batch", 120)))
                if App._log_pressure(self):
                    batch_cap = min(batch_cap, 48)
                if len(new_entries) > batch_cap:
                    self._log_pending = new_entries[batch_cap:]
                    new_entries = new_entries[:batch_cap]
                # THE FIRST PAINT NEVER DUMPS THE WHOLE HISTORY: a filter
                # that matched thousands of already-stored lines (startup,
                # a fresh Show selection) inserted every one of them into
                # the Text - Tk lays out every line, which is seconds of a
                # greyed-out "(Not Responding)" window. The newest page is
                # rendered; the rest keeps flowing in through the pump's
                # own batching.
                _fresh_pane = not str(self.log_text.get("1.0", "2.0")
                                       or "").strip()
                _first_cap = max(batch_cap, int(getattr(
                    profile(), "log_first_paint", 0) or 600))
                if _fresh_pane and len(new_entries) > _first_cap:
                    self._log_pending = (new_entries[_first_cap:]
                                         + (self._log_pending or []))
                    new_entries = new_entries[:_first_cap]
                _normal = False            # the Text is editable right now
                if new_entries:
                    try:
                        _set_state(self.log_text, "normal")
                        _normal = True
                        # decide BEFORE inserting — insertion itself shifts
                        # the view. Keep the pre-insertion yview so the follow/
                        # jump-latest branch below does not read it again.
                        _yv_pre = self.log_text.yview()
                        at_bottom = _yv_pre[1] >= 0.98
                        # slices, never one burst (see the renderer):
                        # a big filter re-render is thousands of lines
                        self._render_log_entries(
                            new_entries, resume=self._log_pump_rest)
                        _set_state(self.log_text, "disabled")
                        _normal = False
                        # CAP THE ON-SCREEN BUFFER: one bounded trim with hysteresis
                        try:
                            lines_now = int(
                                self.log_text.index("end-1c").split(".")[0])
                            keep = min(profile().log_screen_lines,
                                       App._LOG_SCREEN_MAX)
                            if time.monotonic() < getattr(
                                    self, "_log_slow_until", 0.0):
                                keep = min(keep, 700)
                            if App._log_pressure(self):
                                keep = min(keep, 500)
                            if lines_now > keep:
                                _set_state(self.log_text, "normal")
                                self.log_text.delete(
                                    "1.0", f"{lines_now - (keep - 500)}.0")
                                _set_state(self.log_text, "disabled")
                        except (tk.TclError, ValueError):
                            pass
                        # LAYOUT ONCE PER BATCH: Text.insert only marks the
                        # widget dirty and Tk re-lays-out on the next idle.
                        # With a busy DEBUG stream that layout pass never
                        # ended - the visible redraw lag. Flush here so all
                        # N inserts fold into ONE layout, then idle.
                        try:
                            self.log_text.update_idletasks()
                        except (tk.TclError, AttributeError):
                            pass
                    except tk.TclError:
                        pass
                    finally:
                        if _normal:
                            # A FAILED RENDER MUST NOT LEAVE THE PANE
                            # EDITABLE: the reader could then type into the
                            # log. The disabled state is the pane's normal
                            # state, so one restore covers every exit.
                            try:
                                _set_state(self.log_text, "disabled")
                            except tk.TclError:
                                pass
                # COUNT THROTTLE: once a second, not once per tick.
                if (time.monotonic()
                        - getattr(self, "_log_count_at", 0.0)) >= 1.0:
                    self._log_count_at = time.monotonic()
                    self._update_log_count()
            # THE COUNT LABEL MUST NOT LAG THE PANE. It used to be refreshed
            # only on a pass that DRAINED entries, so the last lines of a
            # burst (or a filter change) left it reading "20 of 20" while
            # the history held 25 - the reader sees a wrong total under an
            # otherwise complete log. Whenever this pass leaves nothing
            # queued, the label is the truthful summary of what is shown.
            if not getattr(self, "_log_render_busy", False) and \
                    not getattr(self, "_log_pending", None):
                try:
                    if not self.log.has_pending():
                        self._log_count_at = time.monotonic()
                        self._update_log_count()
                except AttributeError:      # duck-typed test log
                    pass
            App._log_pump_tail(self, entries, scrolling, resizing, _pump_t0)
            # a SLICED render hands its rest to later turns (see
            # _render_log_entries): the tail already ran, and the next
            # batch arms its own timer - so ALWAYS leave a pump pending.
            # A slice that dies without re-arming used to freeze the log
            # for the rest of the session.
            if getattr(self, "_log_pump_after", None) is None:
                self._schedule_log_pump(120)
            if getattr(self, "_log_render_busy", False):
                return
            _delay = 60 if getattr(self, "_log_pending", None) else 250
            if time.monotonic() < getattr(self, "_log_slow_until", 0.0):
                _delay = 450
            if App._log_pressure(self):
                _delay = max(_delay, 600)
            if getattr(self, "_log_pump_after", None) is None:
                # IDLE SLEEP: with nothing queued and nothing left to slice,
                # a STOPPED app reschedules itself LAZILY instead of asking
                # an empty queue four times a second. Log.on_write (and any
                # direct caller) wakes it the moment something is written.
                if self._log_pump_asleep():
                    _delay = max(_delay, App._LOG_PUMP_SLEEP_MS)
                self._schedule_log_pump(_delay)
        except Exception as exc: # noqa: BLE001 — never stop the log pump;
            # only a real shutdown may end it (stray RuntimeErrors used to
            # kill the pump silently, freezing the log)
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            try:
                self.log.error(f"log pump error: {exc}")
            except Exception:
                pass
            try:
                self._schedule_log_pump(250)
            except (tk.TclError, RuntimeError):
                return

    # selector order (index -> minimum rank). 'Everything' LAST: it is
    # the expensive view, so it must never be the accidental default when a
    # themed/half-built combobox returns an empty or unknown value.
    _LOG_FILTER_NAMES = ["Info and above", "Warnings and above", "Errors only",
                         "Everything"]
    _LOG_FILTER_RANKS = [1, 2, 3, 0]

    def _schedule_log_filter(self):
        """Debounce the Find box: rebuilding a 3000-entry filtered view on
        every keystroke was the largest search-path stall on a long
        session."""
        aid = getattr(self, "_log_filter_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        try:
            self._log_filter_after = self.root.after(
                160, self._apply_log_filter)
        except (tk.TclError, RuntimeError):
            self._log_filter_after = None
            self._apply_log_filter()

    def _apply_log_filter(self):
        aid = getattr(self, "_log_filter_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
            self._log_filter_after = None
        names = App._LOG_FILTER_NAMES
        ranks = App._LOG_FILTER_RANKS
        # an EMPTY/unknown selector must fall back to 'Everything', not
        # raise (the selector is readonly, but a half-built tab or a
        # themed skin can hand back '' — an empty search box must never
        # crash the filter either)
        try:
            self._log_min_rank = ranks[names.index(self.log_filter.get())]
        except (ValueError, tk.TclError, AttributeError):
            self._log_min_rank = 1      # safe default, never the flood
        try:
            self._log_query = self.log_search.get().strip().lower()
        except (tk.TclError, AttributeError):
            self._log_query = ""
        # a pending render batch belongs to the OLD filter — a new
        # filter rebuilds from history and must not replay it later
        self._log_pending = []
        # re-render the visible log from the in-app history
        try:
            _set_state(self.log_text, "normal")
            self.log_text.delete("1.0", "end")
            # BATCHED filter rebuild: a large history used to be inserted
            # synchronously (thousands of Tcl calls froze the UI the moment
            # the user typed in the search box). Queue it and let the pump
            # render bounded batches; the text is cleared first.
            self._log_pending = [
                e for e in self._log_all
                if self._log_entry_visible(e[0], e[2])]
            self._log_count_at = 0.0
            _set_state(self.log_text, "disabled")
            self.log_text.yview_moveto(1.0)
            self.jump_latest.pack_forget()
            self._update_log_count()
            # wake the pump immediately instead of the 250 ms idle tick
            try:
                self._schedule_log_pump(10)
            except (tk.TclError, AttributeError):
                pass
        except tk.TclError:
            pass

    def _log_report_text(self, min_rank=None, redact_identity=False):
        rank = self._log_min_rank if min_rank is None else min_rank
        today = time.strftime("%Y-%m-%d")
        lines = [f"HookIP {__version__} log — {today}"]
        # the export is the ONLY place session data exists unencrypted:
        # say so, right at the top of the file
        lines.append("(Decrypted export — contains the same data as the "
                     "encrypted session log; store it carefully.)")
        if redact_identity:
            lines.append("(Identity, paths, e-mails and proxy credentials "
                         "redacted — safe to attach to a bug report.)")
        _redact = None
        if redact_identity:
            # deferred import: diagbundle pulls zipfile/shutil (~63 ms) and
            # must never sit on the exe launch path (test_perf gate)
            from .diagbundle import redact as _redact
        for level, ts, msg, date in self._log_all:
            if logutil.LEVEL_RANK.get(level, 1) >= rank:
                if _redact is not None:
                    msg = _redact(msg)
                # per-entry date: a session spanning midnight must not
                # export older lines under today's date
                lines.append(f"[{date} {ts}] [{level.upper():5}] {msg}")
        return "\n".join(lines)

    def _export_log(self):
        # SHARE-SAFE BY DEFAULT: a saved log usually travels into a bug
        # report, so it applies the same redaction the diagnostic bundle
        # uses (user/computer names, paths, e-mails, proxy credentials).
        # The FULL decrypted copy is still available with the context-menu
        # "Copy all" and is stated in the file header.
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            initialfile=time.strftime("hookip_log_%Y%m%d_%H%M%S.log"),
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self._log_report_text(min_rank=0,
                                               redact_identity=True))
            self.log.ok(f"Log exported to {path} (identity, paths and "
                        "proxy credentials redacted)")
        except OSError as exc:
            self.log.error(f"Log export failed: {exc}")

    # ---- session logs (.hlog) ---------------------------------------
    def _decrypt_log_file(self, path):
        """Decrypt a session .hlog into report text.

        Returns (text, stats). stats carries the counts a reader needs
        to judge the result: lines_total, ok, unreadable, plain. A file
        copied from another Windows account, or one damaged by a
        truncated write, decrypts partially — that is reported line by
        line, never silently dropped.
        """
        from . import dataguard
        stats = {"lines_total": 0, "ok": 0, "unreadable": 0, "plain": 0}
        try:
            fh = _open_session_log(path)
        except OSError as exc:
            # SELF-REPAIR ON DEMAND: an empty-DACL file (a few lines of
            # privileges, created while the folder was mis-ACLed) is
            # fixed right here and the open retried - the user asked for
            # THIS log, and "repairs on the next start" is not an answer.
            _fixed = 0
            try:
                _empty = dataguard.empty_dacl_paths(path)
                if _empty:
                    _fixed = dataguard.repair_inherited_dacls(
                        os.path.dirname(path), _empty)
            except Exception:      # noqa: BLE001 - best effort repair
                _fixed = 0
            if _fixed:
                try:
                    fh = _open_session_log(path)
                except OSError as exc2:
                    return "", dict(stats, error=str(exc2),
                                    repaired=_fixed)
                stats["repaired"] = _fixed
            else:
                return "", dict(stats, error=str(exc))
        try:
            with fh:
                raw = fh.read()
        except (OSError, UnicodeError) as exc:
            return "", dict(stats, error=str(exc))
        out = [f"HookIP session log — {os.path.basename(path)}",
               "(Decrypted export — contains the same data as the "
               "encrypted session log; store it carefully.)", ""]
        for line in raw.splitlines():
            stats["lines_total"] += 1
            txt = dataguard.decrypt_line(line)
            if txt is dataguard.UNREADABLE:
                stats["unreadable"] += 1
                out.append("<this line could not be decrypted — damaged, "
                           "truncated, or written by another Windows "
                           "account>")
            elif txt is None:
                stats["plain"] += 1
                if str(line).strip():
                    out.append(str(line))
            else:
                stats["ok"] += 1
                out.append(str(txt))
        if stats["unreadable"]:
            out.insert(3, f"({stats['unreadable']} of "
                          f"{stats['lines_total']} lines could NOT be "
                          "decrypted — see the marked lines below.)")
        return "\n".join(out), stats

    def _decrypt_selected_log(self):
        """Open a session .hlog and save its DECRYPTED text next to it.

        The .hlog files on disk are DPAPI-encrypted line by line, so a
        log copied out of the folder is unreadable until HookIP itself
        decrypts it. An export is ALSO redacted (user/computer names,
        paths, e-mails, proxy credentials) because a saved log usually
        travels into a bug report; the full text stays in the app.
        """
        try:
            os.makedirs(self._log_dir, exist_ok=True)
        except OSError:
            pass
        path = filedialog.askopenfilename(
            initialdir=self._log_dir,
            title="Decrypt a HookIP session log",
            filetypes=[("HookIP session logs", "*.hlog"),
                       ("Log files", "*.log"), ("All files", "*.*")])
        if not path:
            return
        text, stats = self._decrypt_log_file(path)
        if not text:
            self.log.error(
                "Could not read that log file: "
                + str(stats.get("error") or "unknown error"))
            return
        if stats["ok"] == 0:
            self.log.error(
                "That file contains no line HookIP can decrypt — it is "
                "damaged or was written by another Windows account.")
            return
        # redact like every other export, then write NEXT TO the source
        try:
            from .diagbundle import redact as _redact
            body = _redact(text)
        except Exception:      # noqa: BLE001 - never block an export
            body = text
        stem = os.path.splitext(path)[0]
        target = stem + "_decrypted.log"
        n = 1
        while os.path.exists(target):
            target = f"{stem}_decrypted ({n}).log"
            n += 1
        try:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError as exc:
            self.log.error(f"Decrypted log could not be written: {exc}")
            return
        note = ("identity, paths and proxy credentials redacted")
        if stats["unreadable"]:
            note += (f" · {stats['unreadable']} of "
                     f"{stats['lines_total']} line(s) could not be "
                     "decrypted")
        self.log.ok(f"Decrypted log saved: {target} ({note})")
        try:
            notify.notify("HookIP — log decrypted",
                          f"Saved {os.path.basename(target)} next to "
                          "the session log.", timeout_s=10,
                          expiration_min=30, silent=True)
        except Exception:      # noqa: BLE001 - a toast is a nicety
            pass

    def _copy_log(self):
        _t = time.perf_counter()
        text = self._log_report_text(min_rank=0)
        self._perf_slow("Copy-all text build",
                        (time.perf_counter() - _t) * 1000.0)
        # the button is the reader saying "I am done with the selection":
        # leave the pane unhighlighted instead of locked on Copy all's text
        faq.clear_selection(self.log_text)
        self._copy_text_ui(text, "Log copied to clipboard.")

    def _unselect_log(self):
        """Clear the log's highlighted text (the Unselect button / Esc)."""
        try:
            had = faq.clear_selection(self.log_text)
        except (tk.TclError, AttributeError, RuntimeError):
            return
        if had:
            self.log.info("Selection cleared.")

    @staticmethod
    def _secure_dns_tip_text(st):
        """Detailed Secure-DNS tooltip (live counters, last source)."""
        base = (
            "Live Secure DNS health. Green: encrypted DoH resolution is "
            "active. Amber: DoH is unreachable on this network and "
            "lookups are served by plaintext DNS the network can read or "
            "forge. Tamper alerts are sudden NXDOMAINs for domains that "
            "resolved normally minutes earlier.\n"
            "Fallback order: DoH (encrypted) → stale authenticated "
            "answer → TCP DNS → UDP → the Windows resolver.")
        if not st:
            return base
        try:
            state = ("degraded — plaintext fallback in use"
                     if st.get("degraded") else
                     ("disabled (plain DNS)" if not st.get("doh_enabled")
                      else "active (encrypted DoH)"))
            src = str(st.get("last_source") or "none yet")
            _fd = st.get("filter_dns") or []
            _prod = str(st.get("filter_product") or "")
            _nrpt = st.get("nrpt_rules") or []
            _sysdoh = str(st.get("system_doh") or "")
            _filtered = ""
            if _fd or _prod or _nrpt:
                _who = (_prod or "Cisco Umbrella/OpenDNS")
                if _fd:
                    _who += ": " + ", ".join(str(x) for x in _fd[:3])
                _filtered = ("\nFiltering DNS detected: " + _who
                             + ". Secure DNS bypasses a resolver answer; if "
                             "DoH is blocked, a blocked site will look "
                             "refused - exclude that site to go direct.")
                if _nrpt:
                    _filtered += (f"\n{len(_nrpt)} Windows DNS policy "
                                  "rule(s) redirect the OS resolver: a name "
                                  "needs that policy's answer, which HookIP "
                                   "cannot supply without admin.")
                if _sysdoh:
                    _filtered += ("\nWindows' own DoH policy is active "
                                   f"({_sysdoh}); apps using the OS "
                                   "resolver may not use HookIP's answers.")
            if st.get("intercepted"):
                _filtered += ("\nThis network rewrote plaintext DNS answers "
                              "with a block page this session, so 'the LAN "
                              "resolver answered' is not trusted as a "
                              "split-horizon authority.")
            return (base + "\n\n"
                    f"State: {state}\n"
                    f"Encrypted DoH answers: "
                    f"{int(st.get('encrypted_answers', 0) or 0)}\n"
                    f"Filter-block-page drops: "
                    f"{int(st.get('blockpage_drops', 0) or 0)}\n"
                    f"Plaintext fallbacks this session: "
                    f"{int(st.get('plaintext_fallbacks', 0) or 0)}\n"
                    f"Domains force-bypassed: "
                    f"{int(st.get('bypassed', 0) or 0)}\n"
                    f"Tamper alerts: "
                    f"{int(st.get('tamper_events', 0) or 0)}\n"
                    f"Spoofed answers dropped: "
                    f"{int(st.get('spoof_drops', 0) or 0)}\n"
                    f"Last answer came from: {src}"
                    + _filtered)
        except Exception:      # noqa: BLE001 — tooltip must never break
            return base

    def _process_resource_use(self):
        """(own CPU %, own working-set % of physical RAM) or (None, None).

        Cheap: two kernel counters plus one GetProcessMemoryInfo call,
        sampled at most every 2 s. CPU is averaged over the sampling
        window, so a short burst does not trigger a false "hot" verdict.
        """
        now = time.monotonic()
        prev = getattr(self, "_res_prev", None)
        if prev is not None and now - prev[0] < 2.0:
            return prev[1], prev[2]
        cpu = ram = None
        try:
            import os as _os
            if os.name == "nt":
                ram = _win_ram_percent()
            # own CPU (NOT the machine's): the difference of process
            # kernel+user time across the sampling window, divided by
            # wall time and the logical core count
            times = _os.times() if hasattr(_os, "times") else None
            if times is not None:
                prev_t = getattr(self, "_res_cpu_prev", None)
                cur_t = (now, times.user + times.system)
                self._res_cpu_prev = cur_t
                if prev_t is not None and cur_t[0] - prev_t[0] > 0.05:
                    span = cur_t[0] - prev_t[0]
                    used = cur_t[1] - prev_t[1]
                    cores = _os.cpu_count() or 1
                    cpu = max(0.0, min(100.0, 100.0 * used
                                                    / (span * cores)))
        except Exception:
            cpu = ram = None
        # A SAMPLE THAT COULD NOT BE TAKEN IS NOT A CALM ONE: the cached
        # tuple is not refreshed, so the next tick retries instead of
        # feeding "0 % CPU, 0 % RAM" into the tuner (that false calm data
        # restored the tight profile while the process was busy).
        if cpu is not None and ram is not None:
            self._res_prev = (now, cpu, ram)
        return cpu, ram

    _TUNE_EVERY = 10.0   # seconds between tuner decisions (dashboard tick is
                         # far faster than any real load change)

    def _tune_resources(self):
        """Feed the sampled load back into the performance profile.

        MAIN THREAD ONLY: this mutates the shared profile, so two callers
        (the dashboard tick and any future sampler) must never race. A
        MISSING sample is not a calm one: with one of the two values
        unknown the decision is skipped instead of passing 0.0.
        """
        # THROTTLE FIRST: the sample prices a GetProcessTimes +
        # GetProcessMemoryInfo pair, and it used to be taken on EVERY
        # dashboard tick to be thrown away by the check right below.
        _now = time.monotonic()
        if _now - getattr(self, "_tune_at", 0.0) < App._TUNE_EVERY:
            return
        self._tune_at = _now
        # A GESTURE IS NOT A LOAD. A drag/resize makes Tk's own layout burn
        # CPU, and sampling exactly then reads HookIP as "hot" although the
        # proxy is idle: the tuner would then shrink the log, slow the
        # cadence and flip _resource_hot for up to 10 s AFTER the user let
        # go of the window. While a gesture is live the sample is skipped
        # and the previous verdict stands.
        if (_now < getattr(self, "_resize_until", 0.0)
                or _now < getattr(self, "_move_until", 0.0)):
            return
        cpu, ram = self._process_resource_use()
        if cpu is None or ram is None:
            return
        if threading.current_thread() is not threading.main_thread():
            # never touch Tk-adjacent shared state off-thread
            return
        from .perf import profile
        verdict = profile().tune(cpu, ram)
        if verdict == "tighten":
            self._resource_hot = True
        elif verdict == "restore":
            self._resource_hot = False
        # MIRROR THE VERDICT INTO THE NATIVE HELPER: the C++ planner skips
        # the scatter/random split under load, and the UI cadence above
        # already scaled - both sides react to the SAME measurement.
        _c = cpu or 0.0
        _r = ram or 0.0
        try:
            from . import native as _native
            # SAME AND-RULE as perf.tune: a CPU-only or RAM-only spike is
            # not "under load" for the native planner either.
            _level = 2 if (_c >= 30.0 and _r >= 15.0) else (
                1 if (_c >= 15.0 and _r >= 7.0) else 0)
            if _level != getattr(self, "_native_load", None):
                self._native_load = _level
                _native.set_load(_level)
        except Exception:      # noqa: BLE001 - optional accelerator
            pass
        if verdict:
            self.log.debug(
                f"Resource tuning: {verdict} UI cadence "
                f"(own CPU {cpu:.0f}%, own RAM {ram:.1f}%)")

    def _safe(self, what, fn, *args, **kwargs):
        """Run one UI step; a fault costs THAT step only.

        Optional features (tray, VPN pill, doh badge, sparkline, autostart,
        update pill...) must never take the whole dashboard tick or a tab
        build down: one AttributeError/TclError used to abort everything
        queued after it, so a broken helper looked like "the app does
        nothing". The error is logged once per caller and swallowed.
        """
        try:
            return fn(*args, **kwargs)
        except Exception as exc:   # noqa: BLE001 - isolation is the point
            if what not in getattr(self, "_safe_reported", set()):
                try:
                    self._safe_reported.add(what)
                    self.log.debug(f"{what} skipped: "
                                   f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass
            return None

    def _ui_beat_now(self):
        """Stamp the main-thread beats (cheap: two writes).

        NOT named _ui_beat: that attribute IS the timestamp the stall
        watchdog reads, and a method of the same name replaced it (the
        pre-draw pass then raised "'float' object is not callable").

        NO TIMER OF ITS OWN: the stall watchdog only cares that the UI
        thread is alive, and the 40 ms pre-draw pass already proves that
        far more often than the old dedicated 250 ms chain did. One fewer
        self-perpetuating timer is one fewer wake-up on an idle app.
        """
        now = time.monotonic()
        self._ui_beat = now
        self._ui_beat_slow = now

    def _ui_heartbeat_slow(self):
        """1 Hz beat: the BLOCKED report needs this stale to be REAL."""
        self._ui_slow_after = None
        self._ui_beat_slow = time.monotonic()
        # ARMED ON DEMAND ONLY: a silent session (nothing running, no
        # diagnostics queued, no sleep watcher) does not need a 1 Hz
        # wake-up - the pre-draw pass keeps the fast beat honest, and
        # whoever waits for the slow one calls _ui_beat_slow_ensure().
        if not getattr(self, "_ui_slow_wanted", False):
            return
        try:
            self._ui_slow_after = self.root.after(
                1000, self._ui_heartbeat_slow)
        except (tk.TclError, RuntimeError):
            pass

    def _ui_beat_slow_ensure(self, wanted):
        """Keep the 1 Hz slow beat running only while someone needs it."""
        self._ui_slow_wanted = bool(wanted)
        if not wanted:
            aid = getattr(self, "_ui_slow_after", None)
            if aid is not None:
                try:
                    self.root.after_cancel(aid)
                except (tk.TclError, ValueError, RuntimeError):
                    pass
                self._ui_slow_after = None
        elif getattr(self, "_ui_slow_after", None) is None:
            try:
                self._ui_slow_after = self.root.after(
                    1000, self._ui_heartbeat_slow)
            except (tk.TclError, RuntimeError):
                self._ui_slow_after = None

    def _ui_stall_loop(self):
        """Worker: name the UI-thread call that blocks the window.

        A "Not responding" window on a running proxy is a synchronous call
        inside Tk. This thread samples the main thread's heartbeat and,
        once it is stale (>= 1.0 s), writes ONE log line with the main
        thread's Python stack (sys._current_frames) and every other
        thread's newest frame — the diagnosis the user used to describe
        by hand. Diagnostic only: never raises, never touches Tk.
        """
        import sys
        last_report = 0.0
        while True:
            try:
                if getattr(self, "_closing", None) is not None \
                        and self._closing.is_set():
                    return
            except Exception:   # noqa: BLE001
                return
            time.sleep(0.5)
            now = time.monotonic()
            # SLOW CHANNEL GATE: the 250 ms bit alone cannot tell a
            # frozen window from a sleeping machine (monotonic keeps
            # counting through suspend). The 1 Hz channel is what makes
            # the BLOCKED report real; it is the SAME thread, so a real
            # freeze still trips it.
            _slow_gap = now - getattr(self, "_ui_beat_slow", now)
            # NO BASELINE, NO VERDICT: before the FIRST beat is stamped
            # (construction, before the first repaint) there is nothing to
            # compare against, and reporting it flagged a perfectly
            # responsive start-up as "UI THREAD BLOCKED for 4.3 s".
            _fast_gap = now - getattr(self, "_ui_beat", now)
            if not getattr(self, "_ui_beat_slow", None) or _fast_gap > 6.0:
                continue
            # NO UI OPERATION LEGITIMATELY BLOCKS FOR A MINUTE: anything
            # longer is a suspend/resume (monotonic keeps counting through
            # sleep). 120 s still let a 95-minute sleep through as a
            # "5720 s block"; 60 s is above every real stall the log has
            # ever shown and below any plausible suspend.
            if _slow_gap > 60.0:
                # >2 min with no 1 Hz beat: this was a SUSPEND, not a
                # blocked main thread. Rebaseline and stay quiet (the
                # gap watcher already logs the wake-up).
                self._ui_beat = now
                self._ui_beat_slow = now
                self._ui_stall = False
                continue
            # THE SLOW CHANNEL IS ON DEMAND (proxy running / diagnostics
            # queued): comparing against it while it is DISARMED made a
            # perfectly idle app report "UI THREAD BLOCKED" every 3 s
            # forever - and each such line woke the log pump, feeding a
            # false-stall storm. Fall back to the 150 ms tick's fast beat,
            # which runs for the life of the window.
            _slow_armed = getattr(self, "_ui_slow_after", None) is not None
            _beat_ref = (self._ui_beat_slow if _slow_armed
                         else self._ui_beat)
            raw = min(now - _beat_ref, 59.9)
            if raw < 1.0:
                if getattr(self, "_ui_stall", False):
                    self._ui_stall = False
                    # MEASURE THE STALL, DO NOT GUESS IT: this used to add a
                    # hard-coded 0.5 s to the CURRENT gap, so a 2.7 s freeze
                    # was reported as "~0.7 s" and a 15 468 s phantom as
                    # "~0.7 s" too - the two numbers contradicted each other
                    # in the same log. The time since the last BLOCKED report
                    # is the real length of the freeze - and the freeze STARTS
                    # there, not at the last beat (`now` is a whole sampling
                    # period after the beat went stale), so the old formula
                    # printed "~0.0 s" for freezes the same log had just
                    # measured at 1.2 s and 1.1 s.
                    _held = (max(0.0, now - last_report) if last_report
                             else max(0.0, now - getattr(self, "_ui_beat",
                                                         now)))
                    try:
                        self.log.debug(
                            f"UI thread responsive again after "
                            f"~{_held:.1f} s")
                    except Exception:   # noqa: BLE001
                        pass
                continue
            self._ui_stall = True
            if now - last_report < 3.0:
                continue
            last_report = now
            try:
                frame = sys._current_frames().get(self._ui_tid)
                chain = []
                # ONE FRAME PAST THE LOOP: the outermost caller (main /
                # the Tk binding) is the line that identifies WHERE the
                # user was - the old cap of 8 dropped exactly that, leaving
                # "update_idletasks <- <email>:9561 <- callit <- ...".
                while frame is not None and len(chain) < 12:
                    code = frame.f_code
                    chain.append(f"{code.co_name}@{code.co_filename.rsplit(chr(92), 1)[-1]}"
                                 f":{frame.f_lineno}")
                    frame = frame.f_back
                others = []
                for tid, fr in sys._current_frames().items():
                    if tid == self._ui_tid or fr is None:
                        continue
                    code = fr.f_code
                    if code.co_filename.endswith("threading.py"):
                        continue
                    others.append(f"{code.co_filename.rsplit(chr(92), 1)[-1]}"
                                  f":{code.co_name}")
                self.log.warn(
                    f"UI THREAD BLOCKED for {raw:.1f} s (window not "	
                    "responding). Main-thread stack: "	
                    + " <- ".join(chain)
                    + (" | other threads: " + ", ".join(sorted(set(others))[:6])
                       if others else ""))
            except Exception:   # noqa: BLE001 — diagnostics must not raise
                pass

    def _perf_slow(self, what, ms, limit_ms=120.0):
        _log = getattr(self, "log", None)
        if _log is None:
            return
        """GUI-lag breadcrumb: one log line when a UI-thread section was
        slow enough to be felt. Deliberately cheap (a compare + one
        write) and self-throttled so it can never become the lag it
        reports. The SESSION FILE keeps it even when the on-screen
        filter hides DEBUG, so a freeze reports its own cause.
        """
        if ms < limit_ms:
            return
        _now = time.monotonic()
        _last = getattr(self, "_perf_slow_at", 0.0)
        if _now - _last < 5.0:
            return
        self._perf_slow_at = _now
        try:
            _log.debug(f"UI slow frame: {what} took {ms:.0f} ms")
        except Exception:   # noqa: BLE001 — diagnostics must not raise
            pass

    def _dash_schedule(self, delay):
        """CLAIM the single dashboard timer.

        Every eager caller (tab switch, resize follow-up, pre-draw) used to
        arm its OWN after() while the periodic tick was still pending: two
        or three concurrent dashboard passes, and after a burst of window
        events a growing chain of them. One claimed timer cannot stack.
        """
        aid = getattr(self, "_dash_after", None)
        if aid is not None:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        try:
            self._dash_after = self.root.after(
                max(1, int(delay)),
                lambda: self._refresh_dashboard(True))
        except (tk.TclError, RuntimeError):
            self._dash_after = None

    def _refresh_dashboard(self, _from_timer=False):
        aid = getattr(self, "_dash_after", None)
        self._dash_after = None
        if aid is not None and not _from_timer:
            try:
                self.root.after_cancel(aid)
            except (tk.TclError, ValueError):
                pass
        if App._animating(self):
            # The launch fade/bloom owns the UI for ~0.5 s; a canvas/table
            # re-layout in that window is what makes alpha frames skip.
            self._dash_dirty = True
            self._log_dirty = True
            self._dash_schedule(120)
            return
        if not getattr(self, "_dash_ready", True):
            # CACHE/UI_NOT_READY: the dashboard widgets and their first-data
            # caches are built by _build(). A timer/pre-draw that fires
            # earlier must defer, not touch absent widgets or cache the
            # empty default as a final frame.
            self._dash_dirty = True
            self._dash_schedule(80)
            return
        _frame_t0 = time.perf_counter()
        if App._log_pressure(self):
            try:
                if self.nb.select() == getattr(self, "_log_tab", ""):
                    # the Activity log is the visible heavy view: painting
                    # the hidden dashboard on top of it is pure competition
                    self._dash_dirty = True
                    self._log_dirty = True
                    self._dash_schedule(600)
                    return
            except (tk.TclError, AttributeError):
                pass
        # Only redraw the dashboard widgets while that tab is actually
        # visible. The refresh timer runs for safety guards even when the
        # user is on Settings/Activity/Diagnostics; updating a hidden six-
        # card table, sparkline and Treeview there was pure waste and the
        # main source of resize lag on other tabs.
        try:
            _show_dash = (self.nb.select() == getattr(self, "_dash_tab", ""))
        except (tk.TclError, AttributeError, RuntimeError):
            _show_dash = True
        _now_dash = time.monotonic()
        if (_now_dash < getattr(self, "_resize_until", 0.0)
                or _now_dash < getattr(self, "_move_until", 0.0)):
            # Defer expensive dashboard painting while the user is actively
            # dragging the window edge OR moving the whole window. Guards
            # below still run; _after_move/_after_resize repaint on idle.
            if _show_dash:
                self._dash_dirty = True
                self._pre_apply_tries = 0
            _show_dash = False
        up = down = 0       # safe if the first stats read raises
        try:
            total, active, up, down, failed, blocked = self.stats.totals()
            # the Settings tab is built LAZILY — port_var may not exist on
            # the first ticks (it fired 5/s into the log on a fresh
            # launch until the user opened Settings)
            port_var = getattr(self, "port_var", None)
            typed = ""
            if port_var is not None:
                try:
                    typed = port_var.get()
                except (tk.TclError, RuntimeError):
                    typed = ""
            live_port = (self.cfg.port if self.running
                         else (typed if typed.isdigit() else str(self.cfg.port)))
            port_txt = f"127.0.0.1:{live_port}"
            if self.port_badge.cget("text") != port_txt:
                self.port_badge.configure(text=port_txt)
                self._reflow_header()   # a longer port widens the badge
            def _set_stat(key, text):
                label = self.dash_vars.get(key)
                if label is None:
                    return
                try:
                    if str(label.cget("text")) == str(text):
                        return
                    label.configure(text=str(text))
                except tk.TclError:
                    return
                self._flash_stat(key)

            if _show_dash:
                _set_stat("connections", total)
                for key, count in (("active", active), ("failed", failed),
                                   ("blocked", blocked)):
                    lit, normal = self._dash_colors[key]
                    label = self.dash_vars.get(key)
                    if label is None:
                        continue
                    try:
                        if str(label.cget("text")) != str(count):
                            label.configure(text=str(count),
                                            fg=lit if count else normal)
                            self._flash_stat(key)
                    except tk.TclError:
                        pass
                _set_stat("down", self._fmt_bytes(down))
                _set_stat("up", self._fmt_bytes(up))
            # crash protection must never silently vanish: the watchdog is a
            # separate process and can die without anyone noticing. With v3
            # there are TWO children — re-arm the pair whenever one dies,
            # not just when the protection is fully gone.
            if self.running:
                if self.watchdog.watchers() < 2:
                    self._wd_restarts = getattr(self, "_wd_restarts", 0) + 1
                    if self._wd_restarts <= 3:
                        try:
                            respawned = self.watchdog.ensure_pair()
                            if respawned:
                                # respawn ONLY the dead twin — the old
                                # start()-based re-arm first KILLED the
                                # healthy one, leaving a 1-2 s window with
                                # NO crash protection on every re-arm
                                self.log.warn(
                                    "Watchdog child died — respawned it "
                                    "without touching the healthy twin "
                                    f"({self.watchdog.watchers()} of 2 "
                                    "protection processes live).")
                            else:
                                # the LIVE port (same rule the drift repair
                                # and Start use) — cfg.port is its only
                                # possible value while running, but stay
                                # consistent
                                self.watchdog.start(
                                    self._live_port or self.cfg.port)
                                self.log.warn(
                                    "Watchdog child died — restarted "
                                    f"automatically ({self.watchdog.watchers()} "
                                    "of 2 protection processes were live).")
                        except OSError:
                            pass
                    elif not getattr(self, "_wd_cap_warned", False):
                        # the restart cap gave up — say it ONCE instead of
                        # leaving crash protection silently degraded/gone
                        self._wd_cap_warned = True
                        self.log.warn(
                            "Watchdog restart cap reached — crash "
                            "protection is degraded. The proxy still "
                            "works; restart HookIP to re-arm it.")
                        try:
                            notify.notify(
                                "HookIP — crash protection degraded",
                                "The watchdog kept dying and restarts "
                                "gave up. The proxy still works; restart "
                                "HookIP to re-arm crash protection.",
                                timeout_s=30)
                        except Exception:
                            pass
                else:
                    self._wd_restarts = 0
                    self._wd_cap_warned = False   # healthy again — re-arm
                # DESYNC WATCH (crash-safety mirror): while HookIP is
                # running, the system proxy MUST point at its port. A
                # watchdog-forced restore, another tool changing the
                # setting, or a group-policy refresh silently takes
                # HookIP OUT of the path — the UI keeps saying 'running'
                # while traffic flows direct. Poll the registry every dash
                # tick (a registry read is ~us) and warn throttled.
                try:
                    self._system_proxy_guards()
                except Exception:          # noqa: BLE001 — guards must never break the tick
                    pass
            # ANTI-TAMPER WATCH: a debugger attached to HookIP's PID (or
            # an RE tool parked on the machine) can dump memory — the one
            # place the whole key exists for a moment. Warn-only, throttled
            # toasts; never changes behavior (no self-denial-of-service).
            self._safe("anti-tamper watch", self._antitamper_tick)
            # RESOURCE FEEDBACK: HookIP keeps its own CPU/RAM footprint
            # in view and backs the UI cadence off when it competes with
            # the proxy or grows too heavy — then restores it when calm.
            self._safe("resource tuning", self._tune_resources)
            # CRASH-RESTORE BELT: while the proxy runs, the RunOnce entry
            # and its restore.cmd must really exist — an "End task" or a
            # power cut is exactly when they are the only way back. Checked
            # once a minute on a worker thread (registry I/O never on the
            # UI thread).
            # SINGLE-FLIGHT: a check stuck on the registry used to be
            # joined by a NEW thread every 60 s. One at a time, and the
            # busy flag is cleared by the worker itself.
            _belt_now = time.monotonic()
            if (self.running and not getattr(self, "_belt_busy", False)
                    and _belt_now - getattr(
                        self, "_belt_checked_at", 0.0) > 60.0):
                self._belt_checked_at = _belt_now
                self._belt_busy = True
                try:
                    threading.Thread(target=self._restore_belt_tick,
                                     daemon=True,
                                     name="hookip-restorebelt").start()
                except Exception:      # noqa: BLE001 - best effort
                    self._belt_busy = False
            # SECURE-DNS BADGE: what the activity log only says in WARNs,
            # the dashboard now says at a glance (text compared, so the
            # update is a no-op most ticks)
            badge = getattr(self, "doh_badge", None)
            if badge is not None and _show_dash:
                txt = None
                color = MUTED
                if not self.running:
                    # The proxy is OFF: saying "DoH active" here was a lie
                    # (the screenshot that reported this had 0 connections
                    # and a stopped proxy). No resolver work while stopped.
                    txt = "Secure DNS: stopped"
                elif self.proxy is None:
                    txt = "Secure DNS: starting…"
                else:
                    try:
                        st = self.proxy.resolver.secure_dns_status()
                        txt, color = secure_dns_badge_text(st)
                        if st["bypassed"]:
                            txt += f" · {st['bypassed']} domain(s) on plain DNS"
                        if st["tamper_events"]:
                            txt += (f" · {st['tamper_events']} tamper "
                                    "alert(s)")
                            color = WARN
                        if st.get("spoof_drops"):
                            # DETECTION, not silence: a poisoned/sinkholed
                            # answer used to look exactly like "the site is
                            # down". Name it on the badge.
                            txt += (f" · {st['spoof_drops']} spoofed "
                                    "answer(s) dropped")
                            color = WARN
                    except Exception:      # noqa: BLE001 — badge must never break the tick
                        txt = None
                if txt is not None and txt != getattr(self, "_last_doh_badge", None):
                    self._last_doh_badge = txt
                    badge.configure(text=txt, fg=color)
                    # DETAILED TOOLTIP: the badge says what is happening,
                    # the tip now says HOW MUCH: fallbacks, domains on
                    # plain DNS, tamper alerts and the last answer source.
                    _st = None
                    if self.running and self.proxy is not None:
                        try:
                            _st = self.proxy.resolver.secure_dns_status()
                        except Exception:
                            _st = None
                    try:
                        self.doh_tip.set_text(
                            App._secure_dns_tip_text(_st))
                    except Exception:
                        pass
            if _show_dash and self.root.state() == "normal":
                self._safe("sparkline repaint", self._draw_spark)
            if not _show_dash or self.root.state() != "normal":
                # minimized OR hidden to tray ('withdrawn' — the old
                # '!= iconic' check still redrew every tick while hidden)
                # skip the expensive top-domains redraw (stats keep
                # accumulating; the watchdog check above still ran)
                pass
            else:
                # kept inside the tick try: a broken table must not
                # leave _dash_dirty set forever (it did - the pre-draw
                # chain then re-ran every frame for nothing)
                top = self.stats.top_domains()
                if top != getattr(self, "_top_cache", None):
                    _hosts = tuple(row[0] for row in top)
                    _rows = [(host, str(conns), self._fmt_bytes(bup),
                                  self._fmt_bytes(bdown))
                             for host, conns, bup, bdown in top]
                    _kids = self.dom_tree.get_children()
                    if _hosts == getattr(self, "_top_hosts", None) and len(_kids) == len(_rows):
                        # ORDER unchanged: only counts/bytes moved — update the
                        # cells in place instead of delete+reinsert of the full
                        # table twice a second while traffic flows
                        for _iid, _vals in zip(_kids, _rows):
                            if tuple(self.dom_tree.item(_iid, "values")) != _vals:
                                self.dom_tree.item(_iid, values=_vals)
                    else:
                        for _iid in _kids:
                            self.dom_tree.delete(_iid)
                        for _vals in _rows:
                            self.dom_tree.insert("", "end", values=_vals)
                        self._top_hosts = _hosts
                    self._top_cache = top
                    self._dash_dirty = False
                    try:
                        if self._top_hosts:
                            self.dom_empty.place_forget()
                        else:
                            self.dom_empty.place(relx=0.5, rely=0.55,
                                                 anchor="center")
                    except (tk.TclError, AttributeError):
                        pass
        except Exception as exc:  # noqa: BLE001 — one bad frame must not
            # permanently kill the dashboard (it would freeze silently)
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            try:
                self.log.error(f"dashboard refresh error: {exc}")
            except Exception:
                pass
        # the 1 Hz beat exists for a RUNNING proxy: a detached, silent
        # session leaves the stall watchdog on the 40 ms pre-draw beat
        self._ui_beat_slow_ensure(bool(self.running))
        try:
            # hardware-scaled cadence: redraw less often on weak machines,
            # and drop to the idle cadence when nothing is flowing
            from .perf import profile
            p = profile()
            if self.running:
                # an idle RUNNING proxy does not need the high-tier 500 ms
                # cadence: use the fast tick only while bytes are actually
                # moving, otherwise the same idle cadence as a stopped app.
                # A page that HAS traffic still idles between requests:
                # keep the fast cadence for a short grace window after the
                # last byte, then fall back (otherwise background ad/idle
                # keep-alives kept the app pinned at the high tier).
                _now_bytes = up + down
                _now_t = time.time()
                if _now_bytes != getattr(self, "_last_dash_bytes", -1):
                    self._last_dash_bytes = _now_bytes
                    self._last_bytes_t = _now_t
                _busy = (_now_t - getattr(self, "_last_bytes_t", 0.0)) < 5.0
                interval = (p.dash_interval_ms if _busy
                            else p.idle_dash_interval_ms)
                # SLOW-FRAME BACKOFF: a huge table or a weak GPU can make
                # one redraw take tens of milliseconds. Keeping the fast
                # cadence then stacks frames faster than the UI thread
                # can paint — the visible stutter users called 'lag'.
                # After one slow frame, drop to the idle cadence for a
                # short cool-down instead of hammering the same work.
                _frame_ms = (time.perf_counter() - _frame_t0) * 1000.0
                self._perf_slow("dashboard refresh", _frame_ms, 90.0)
                self._note_frame(_frame_ms)
                if _frame_ms > 60.0:
                    self._dash_slow_until = _now_t + 10.0
                if _now_t < getattr(self, "_dash_slow_until", 0.0):
                    interval = p.idle_dash_interval_ms
            else:
                interval = p.idle_dash_interval_ms
            self._dash_schedule(interval)
        except (tk.TclError, RuntimeError):
            self._dash_schedule(500)

    # how fast the sparkline scale gives back gained range (per frame,
    # only while traffic is still flowing - an idle graph holds its scale
    # exactly, so identical frames are still skipped)
    _SPARK_DECAY = 0.94

    @staticmethod
    def _spark_series(samples, max_points=180):
        """Decimate the history to at most `max_points` PEAK-preserving points.

        The sampling ring holds 720 samples (3 min at 4 Hz) but a canvas
        700 px wide can show ~350 distinct x positions; drawing 720 points
        cost 1.7 ms per frame for detail nobody can see. Each output point
        is the MAX of its bucket, so a one-sample spike is never dropped -
        the graph looks identical and the frame costs ~4x less, which is
        what pays for a much higher frame rate.
        """
        try:
            data = list(samples)
            n = len(data)
            if n <= 0:
                return []
            if n <= max_points:
                return data
            bucket = n / float(max_points)
            out = []
            for i in range(max_points):
                lo = int(i * bucket)
                hi = max(lo + 1, int((i + 1) * bucket))
                chunk = data[lo:hi]
                if not chunk:
                    continue
                out.append((max(u for u, _d in chunk),
                            max(d for _u, d in chunk)))
            return out
        except (TypeError, ValueError):
            return list(samples or [])

    @staticmethod
    def _spark_peak_for(samples, prev, dt=None):
        """Scale for the throughput graph, with hysteresis instead of snaps.

        Up instantly (a burst must be readable), down gradually: the old
        max-of-window recompute rescaled the whole curve in one frame the
        moment a burst left the window, which read as the graph jumping.
        """
        try:
            cur = max((max(u, d) for (u, d) in samples), default=0.0)
            cur = float(cur)
            prev = float(prev or 0.0)
        except (TypeError, ValueError):
            return 1.0
        if cur <= 0.0:
            # IDLE: hold the scale. A flickering scale on an idle graph
            # would also defeat the identical-frame skip.
            return prev if prev > 0.0 else 1.0
        if cur >= prev or prev <= 0.0:
            return cur
        # FRAME-RATE INDEPENDENT DECAY: the factor was applied per FRAME,
        # so raising the repaint rate to ~14 fps made the scale collapse
        # about three times faster in wall-clock time. `dt` (seconds since
        # the previous frame) normalises it to the original 0.2 s step.
        try:
            _dt = 0.2 if dt is None else max(0.0, min(5.0, float(dt)))
        except (TypeError, ValueError):
            _dt = 0.2
        decayed = prev * (App._SPARK_DECAY ** (_dt / 0.2))
        if cur < decayed * 0.05:
            # traffic fell off a CLIFF (a download finished, a game closed):
            # decaying from a 1 GB/s peak would leave a flat line hugging
            # the bottom for ~40 more frames. A 20x drop is the snap case;
            # an ordinary decline (within 20x) still animates smoothly.
            return cur
        return max(cur, decayed)

    def _draw_spark(self):
        # LEAN MODE: the sparkline is decoration. On a machine whose UI
        # passes already overrun a frame, redrawing 180 points twice a
        # second is paid in visible lag - cap it to once every 2 s.
        if getattr(self, "_lean_ui", False):
            _now_lean = time.monotonic()
            if _now_lean - getattr(self, "_spark_lean_at", 0.0) < 2.0:
                return
            self._spark_lean_at = _now_lean
        # 720 samples = 3 minutes at the 4 Hz sampling rate (the same
        # window the old 1 Hz ring covered, with 4x the resolution)
        samples = list(self.stats.snapshot_samples())[-720:]
        # SMOOTH SCALE (no snapping): the peak used to be re-computed as
        # the max of the window on EVERY frame, so when a burst slid out
        # of the 180-sample window the whole curve was rescaled in one
        # frame - the graph visibly jumped even though nothing changed at
        # that instant. The scale now snaps UP immediately (a burst must
        # be visible) and decays gradually while traffic continues.
        _frame_dt = None
        try:
            _prev_t = getattr(self, "_spark_prev_t", None)
            _now_t = time.monotonic()
            if _prev_t is not None:
                _frame_dt = _now_t - _prev_t
            self._spark_prev_t = _now_t
        except (TypeError, ValueError):
            _frame_dt = None
        peak_hold = App._spark_peak_for(samples,
                                        getattr(self, "_spark_peak", 0.0),
                                        _frame_dt)
        self._spark_peak = peak_hold
        # SKIP IDENTICAL FRAMES: the spark used to delete+redraw the whole
        # canvas every tick even when NOTHING flowed (idle-but-running
        # appends (0, 0) samples — the picture never changes). Two full
        # canvas repaints per second on the UI thread bought nothing;
        # when the tail sample, sample count and peak are all unchanged
        # the drawn frame would be identical — leave the canvas alone.
        peak_now = peak_hold
        # Hash only NON-ZERO samples, and only the LAST 60 of them: a
        # running app appends (0,0) every second between bursts, so the
        # old whole-ring hash changed on every tick (a full canvas redraw
        # ~2x/s while visually identical). 60 s of history still catches
        # any curve change; older identical-looking data costs nothing.
        # 240 samples at 4 Hz = the last 60 s of activity (the same
        # "ignore the idle tail" rule, at the new resolution)
        _activity = tuple((u, d) for (u, d) in samples[-240:] if u or d)
        sig = (hash(_activity), peak_now,
               self.spark.winfo_width(), self.spark.winfo_height(),
               self.running)   # a Start/Stop re-paints
        if sig == getattr(self, "_last_spark_sig", None):
            return
        # THROTTLE: live traffic changes the tail sample every 500 ms;
        # rebuilding a 180-point smooth canvas twice a second is wasted
        # paint when the user cannot read more than ~1 Hz. Geometry and
        # Start/Stop changes bypass the throttle.
        _now = time.monotonic()
        _geom = (self.spark.winfo_width(), self.spark.winfo_height(),
                 self.running)
        # FRAME RATE: the graph samples at 4 Hz, so a 0.7 s throttle drew
        # only every third point and the curve stepped. While traffic is
        # flowing it now repaints at ~5 fps (0.2 s); a quiet graph keeps
        # the slow cadence (nothing to animate, and idle frames must stay
        # skippable).
        # ~14 fps while bytes are moving (a download looks live instead of
        # stepping), 0.7 s when the graph is static. The decimated series
        # above keeps a frame at ~0.4 ms, so the higher rate is cheaper
        # than the old 720-point frame at 5 fps.
        _busy_now = bool(samples) and (samples[-1][0] or samples[-1][1])
        _spark_gap = 0.07 if _busy_now else 0.7
        if (_now - getattr(self, "_last_spark_t", 0.0) < _spark_gap
                and _geom == getattr(self, "_last_spark_geom", None)):
            return
        self._last_spark_sig = sig
        self._last_spark_t = _now
        self._last_spark_geom = _geom
        self.spark.delete("all")
        w = max(50, self.spark.winfo_width() - 8)
        h = self.spark.winfo_height() - 8
        # ONE thread-safe copy per frame (the old code copied the 180-sample
        # ring a second time after delete; same data, double the lock/copy)
        if not self.running:
            # THE STOPPED PICTURE IS ITS OWN FRAME: it used to be drawn after
            # the size maths and then silently dropped whenever the canvas
            # measured <= 50 px (the tab was not laid out yet), leaving an
            # EMPTY graph - the "chart does nothing" report.
            self.spark.create_text(
                max(20, self.spark.winfo_width()) // 2,
                max(20, self.spark.winfo_height()) // 2,
                text="stopped — press Start to see live throughput",
                fill=MUTED, font=("Segoe UI", 9),
                width=max(20, self.spark.winfo_width() - 40),
                justify="center", anchor="center")
            return
        if len(samples) < 2 or h <= 14:
            # NOTHING TO DRAW IS STILL A FRAME: an empty canvas reads as a
            # broken chart, so it gets the same honest note as 'stopped'.
            self.spark.create_text(
                max(20, self.spark.winfo_width()) // 2,
                max(20, self.spark.winfo_height()) // 2,
                text=("waiting for the first traffic — a page load shows up "
                      "here within a second"),
                fill=MUTED, font=("Segoe UI", 9),
                width=max(20, self.spark.winfo_width() - 40),
                justify="center", anchor="center")
            return
        peak = max(1.0, peak_now)
        # DRAW THE DECIMATED SERIES, not the raw ring: same picture, 4x
        # cheaper frame (see _spark_series)
        drawn = App._spark_series(samples, 180)
        step = w / max(1, len(drawn) - 1)
        # faint baseline + midline: two lines/tick, no layout cost, but
        # the graph is readable at a glance instead of floating strokes
        self.spark.create_line(4, h - 4, w + 4, h - 4, fill="#1f2633")
        if h > 44:
            self.spark.create_line(4, h / 2, w + 4, h / 2,
                                   fill="#171d28", dash=(2, 6))

        def line(idx, color):
            pts = []
            for i, (u, d) in enumerate(drawn):
                v = u if idx == 0 else d
                y = h - 4 - (v / peak) * (h - 10)
                pts.append(4 + i * step)
                pts.append(max(2, y))
            if len(pts) >= 4:
                # NO spline (the keyword turns smooth on): Tk recomputes
                # a quadratic curve through
                # every point on EVERY redraw, and that alone measured 4 ms
                # of layout for one 180-point line (23 ms in this window).
                # The curve is already peak-decimated and 1.6 px thick, so
                # the spline changed nothing visible - it only cost frames.
                self.spark.create_line(*pts, fill=color, width=1.6)

        line(0, ACCENT)     # up
        line(1, OK)         # down
        # endpoint dots: the newest sample gets a clear "now" marker
        _last_x = 4 + (len(drawn) - 1) * step
        for _idx, _color in ((0, ACCENT), (1, OK)):
            _v = samples[-1][_idx]
            _y = max(2, h - 4 - (_v / peak) * (h - 10))
            self.spark.create_oval(_last_x - 2.5, _y - 2.5,
                                   _last_x + 2.5, _y + 2.5,
                                   fill=_color, outline="")
        # LIVE READOUT: still the newest sample, but with the numbers that
        # make the picture readable at a glance - the rate now, the peak of
        # the visible window and the session totals (the label promised a
        # 3-minute window; nothing on the canvas said so).
        if samples:
            u_now, d_now = samples[-1]
            self.spark.create_text(
                10, 12, anchor="w",
                text=f"now ↓{self._fmt_bytes(d_now)}/s  ↑"
                     f"{self._fmt_bytes(u_now)}/s",
                fill=FG, font=("Segoe UI", 8))
        try:
            _tot = self.stats.totals()
            _up_tot, _down_tot = _tot[2], _tot[3]
            _ctx = f"3 min · Σ↓{self._fmt_bytes(_down_tot)}"
        except (AttributeError, IndexError, TypeError):
            _ctx = "last 3 min"
        self.spark.create_text(w - 10, 12, anchor="e",
                               text=f"peak {self._fmt_bytes(peak)}/s · {_ctx}",
                               fill=MUTED, font=("Segoe UI", 8))

    @staticmethod
    def _fmt_bytes(n):
        for unit in ("B", "KB", "MB", "GB"):
            if abs(n) < 1024:
                return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
            n /= 1024
        return f"{n:.1f} TB"

    # ------------------------------------------------------------------
    def _hook_exception_logging(self):
        """Persist every uncaught error to the session log — even after the
        app closes or crashes, the file on disk shows what went wrong."""
        import traceback   # deferred (exe load speed)

        def fmt(val):
            return "".join(traceback.format_exception_only(type(val), val)).strip()

        def where(tb):
            # A bare 'Internal error: TclError: unknown option "-state"'
            # named no widget and no line, so six repeats over four seconds
            # were impossible to trace. The LAST frame is the failing call.
            try:
                frames = traceback.extract_tb(tb)
                if frames:
                    last = frames[-1]
                    return (f" at {os.path.basename(last.filename)}:"
                            f"{last.lineno} ({last.name})")
            except Exception: # noqa: BLE001 — diagnosing must not recurse
                pass
            return ""

        def tk_exc(_exc, val, tb):
            try:
                self.log.error(f"Internal error: {fmt(val)}{where(tb)}")
            except Exception:
                pass

        def th_exc(args):
            if args.exc_type is SystemExit:
                return
            name = args.thread.name if args.thread else "thread"
            try:
                self.log.error(f"Internal error in {name}: "
                               f"{fmt(args.exc_value)}"
                               f"{where(getattr(args, 'exc_traceback', None))}")
            except Exception:
                pass

        self.root.report_callback_exception = tk_exc
        threading.excepthook = th_exc

    def _clear_cache(self):
        if not self.proxy:
            self.log.info("The DNS cache lives in RAM inside a running proxy "
                          "(nothing is stored on disk) — start the proxy first.")
            return
        r = self.proxy.resolver
        pos, neg = r.cache_stats()
        if pos + neg == 0:
            self.log.info("DNS cache is already empty — entries build up "
                          "automatically as you browse.")
            return
        sample = ", ".join(r.cache_hosts()[:5])
        more = f" (+{pos - 5} more)" if pos > 5 else ""
        r.clear_cache()
        pos2, neg2 = r.cache_stats()
        self.log.ok(
            f"DNS cache cleared: {pos} host entries and {neg} negative "
            f"(blocked/NXDOMAIN) entries dropped"
            f"{f' — e.g. {sample}{more}' if sample else ''}. "
            f"Before: {pos}+{neg}, after: {pos2}+{neg2}. New lookups start "
            "immediately as you browse.")

    def run_diagnostics(self, sections="all"):
        """sections: 'all' | 'dns' | 'tunnel' | 'system'"""
        if self._diag_running:
            self.log.info("Diagnostics are already running — one moment.")
            return
        self._diag_running = True
        # lazy tabs: the Diagnostics tab must EXIST before its tree is
        # used (a fresh launch never built it; the builder runs on the
        # tab's first open — force it here so 'Run full check' can clear
        # and render immediately)
        if "diagf" not in self._built_tabs:
            try:
                self._build_diag_tab()
            except Exception as exc:   # noqa: BLE001 — a failed build must
                # UNLATCH _diag_running: it was set True above, and a
                # crash here used to leave diagnostics permanently
                # 'already running' (every later check refused)
                self._diag_running = False
                try:
                    self.log.error(
                        f"Diagnostics could not start — the tab failed to "
                        f"build ({type(exc).__name__}: {exc}). Click the "
                        f"Diagnostics tab once, then run the check again.")
                except Exception:
                    pass
                self._tab_build_error("diagf", "Diagnostics", exc)
                return
            self._built_tabs.add("diagf")
        tree = getattr(self, "diag_tree", None)
        if tree is None:
            self._diag_running = False
            self.log.error("Diagnostics unavailable (tab could not be "
                           "built) — try reopening the app.")
            return
        for iid in tree.get_children():
            tree.delete(iid)
        self._diag_results = []
        self._diag_pending = [] # rows held during a scroll gesture
        for b in self._diag_buttons:
            _set_state(b, "disabled")
        self._diag_result("Diagnostics", "running", time.strftime("%H:%M:%S"), "info")

        # capture Tk variables on the MAIN thread — the work() thread below
        # must never touch Tk/Tk variables (cross-thread Tcl access is
        # undefined behavior and has crashed interpreters). Lazy Settings
        # tab: the force-build above guarantees ONLY the diag tab — read
        # the Settings vars defensively (they may not exist yet).
        port_var = getattr(self, "port_var", None)
        ui_port = self.cfg.port
        if port_var is not None and port_var.get().isdigit():
            ui_port = int(port_var.get())
        try:
            frag_var = getattr(self, "frag_var", None)
            ui_frag = (max(1, int(frag_var.get())) if frag_var is not None
                       else max(1, self.cfg.fragment_size))
        except (ValueError, tk.TclError, RuntimeError):
            ui_frag = max(1, self.cfg.fragment_size)
        # the excluded-domains box too: _parse_excluded() reads the Tk Text
        # widget, and _diag_settings used to call it FROM THE WORKER — a
        # cross-thread Tcl call that could deadlock the MAIN thread inside
        # its own Tcl call (the visible 'Not Responding' freeze mid-report:
        # rows stopped pumping while the worker kept running). Lazy
        # Settings tab: no box yet → fall back to the saved config list.
        excl_text = getattr(self, "excl_text", None)
        if excl_text is not None:
            ui_pats = self._parse_excluded()
        else:
            ui_pats = list(self.cfg.excluded)

        def work():
            winproxy.set_thread_description("hookip-diagnostics")
            try:
                if sections in ("all", "system"):
                    self._diag_system()
                if sections == "all":
                    self._diag_settings(ui_port, ui_frag, ui_pats)
                if sections in ("all", "dns"):
                    self._diag_dns(ui_frag)
                if sections in ("all", "tunnel"):
                    self._diag_tunnel()
                self._diag_result("Summary", "done", "", "info")
            except Exception as exc:  # noqa: BLE001
                self._diag_result("Diagnostics", "error", str(exc), "fail")
            finally:
                self._diag_running = False
                self._ui_queue.put(("diag_done", ()))

        threading.Thread(target=work, daemon=True).start()

    def _diag_settings(self, ui_port=None, ui_frag=None, ui_pats=None):
        """Sanity of the numeric settings + port availability.
        ui_port/ui_frag/ui_pats are captured on the main thread before
        this runs (background threads must not read Tk variables or
        widgets — the excluded-box read from here used to be a
        cross-thread Tcl call that could hang the whole UI)."""
        self._diag_section("Settings")
        try:
            # NO Tk fallback: a direct worker call must not read port_var
            port = ui_port if ui_port is not None else self.cfg.port
            ok = 1 <= port <= 65535
            self._diag_result("Local port", "OK" if ok else "FAIL",
                              f"{port}" if ok else f"{port} is not in 1–65535",
                              "ok" if ok else "fail")
            if ok:
                if self.running and port == self.cfg.port:
                    self._diag_result("Port availability", "OK",
                                      "in use by HookIP itself (running)", "ok")
                else:
                    # ONE probe (hookip/portfree.py): the Diagnostics
                    # report, the Settings field and Start's bind must not
                    # describe the same refusal three different ways.
                    _ok_p, _why_p = portfree.probe(port)
                    if _ok_p:
                        note = (f" — differs from the running proxy on "
                                f"{self.cfg.port} (press ⏹ Stop, then ▶ Start "
                                "to switch)" if self.running else "")
                        self._diag_result("Port availability", "OK",
                                          f"{port} is free{note}", "ok")
                    elif "Windows" in _why_p:
                        self._diag_result(
                            "Port availability", "FAIL",
                            f"{port}: {_why_p} (Hyper-V/WSL/Docker reserve "
                            "large blocks); Start would refuse it", "fail")
                    else:
                        self._diag_result("Port availability", "WARN",
                                          f"{port}: {_why_p} — Start "
                                          "would refuse it", "warn")
        except (ValueError, tk.TclError):
            self._diag_result("Local port", "FAIL", "not a number (1–65535)", "fail")
        try:
            # NO Tk fallback: a direct worker call must not read frag_var
            frag = ui_frag if ui_frag is not None else max(1, self.cfg.fragment_size)
            ok = 1 <= frag <= 255
            self._diag_result("Fragment size", "OK" if ok else "FAIL",
                              f"{frag} bytes" if ok else f"{frag} is not in 1–255",
                              "ok" if ok else "fail")
        except (ValueError, tk.TclError):
            self._diag_result("Fragment size", "FAIL", "not a number (1–255)", "fail")
        # ui_pats is ALWAYS supplied by run_diagnostics (captured on the
        # main thread); a None fallback stays non-Tk (cfg snapshot) so no
        # code path here can ever touch a widget from the worker
        pats = ui_pats if ui_pats is not None else list(
            getattr(self.cfg, "excluded", ()) or ())
        _bad = [p for p in pats if App._unusable_in_pac(p)]
        _size_note = ""
        _size_warn = False
        try:
            total = _bypass_list_chars(pats)
            if total > 1900:
                # the same truth the Start warn gives, in the report the
                # user reads when something is off — a silently truncated
                # manual bypass list is exactly the kind of thing that
                # belongs in diagnostics, not only in a one-time log line
                _size_note = (f" · bypass list ~{total} chars — Windows "
                              "truncates the manual-mode list around 2 KB, "
                              "some entries get an extra hop there")
                _size_warn = True
        except Exception:
            pass
        if _bad:
            self._diag_result(
                "Excluded domains", "WARN",
                f"{len(pats) - len(_bad)}/{len(pats)} usable — the PAC "
                f"ignores: {', '.join(_bad[:3])}{_size_note}", "warn")
        elif _size_warn:
            self._diag_result("Excluded domains", "WARN",
                              f"{len(pats)} valid pattern(s){_size_note}",
                              "warn")
        else:
            self._diag_result("Excluded domains", "OK",
                              f"{len(pats)} valid pattern(s){_size_note}", "ok")
        try:
            from . import dataguard as _dg
            # READ-ONLY check — this used to call Config.save() from the
            # diagnostics worker thread, which recreated settings.json even
            # with 'Remember settings' off and raced the main thread's saves
            enc = _dg.is_encrypted_file(SETTINGS_PATH, _dg.CFG_MAGIC)
            if not os.path.exists(SETTINGS_PATH):
                self._diag_result("Settings file", "OK",
                                  "not saved yet ('Remember settings' is off)", "ok")
            elif enc:
                self._diag_result("Settings file", "OK",
                                  SETTINGS_PATH + " · encrypted at rest "
                                  "(per-install key)", "ok")
            else:
                self._diag_result("Settings file", "WARN",
                                  SETTINGS_PATH + " · settings stored as "
                                  "plaintext (re-encrypts on next save)", "warn")
        except OSError as exc:
            self._diag_result("Settings file", "WARN",
                              f"cannot read: {exc}", "warn")

    def _diag_system(self):
        self._diag_section("System")
        # shutdown/logoff safety visibility: the watcher is a safety LAYER
        # — if it is not running, the RunOnce entry is the only restore
        # path left and the user should see that in the report, not dig
        # through debug logs
        if self._end_watch is not None and self._end_watch.armed():
            # HONEST COVERAGE, NOT JUST "ARMED": say WHICH signal is
            # standing guard, so "the lid was not noticed" is diagnosable
            # from the report alone.
            _how = "input-idle clock + power broadcasts"
            self._diag_result("Shutdown / sleep safety", "OK",
                              "session-end + power watcher running ("
                              f"{_how}) — logoff, reboot, shutdown and "
                              "sleep restore the proxy", "ok")
        else:
            self._diag_result("Shutdown / sleep safety", "WARN",
                              "watcher not running — the RunOnce crash "
                              "entry is the only shutdown/sleep restore path "
                              "(restarting HookIP re-arms the watcher)",
                              "warn")
        # C++/Python mix visibility: the release ships HookIPNative.dll
        # for the ClientHello parser; source runs and unsupported arches
        # use the pure-Python fallback. Say which one is active.
        try:
            # SELF-CHECK FIRST: distinguish "never packaged" from "present
            # but damaged/quarantined/older" - the old row collapsed all of
            # them into a neutral "Python fallback" info line, so a broken
            # DLL looked like a design choice instead of a broken install.
            _nat_report = _nativeparser.selfcheck()
            _nat_state = str(_nat_report.get("state") or "")
            if _nat_state in ("ok", "partial"):
                _nat_detail = ("C++ accelerator loaded | "
                               + os.path.basename(_nat_report.get("found")
                                                  or ""))
                if _nat_report.get("detail"):
                    _nat_detail += " | " + str(_nat_report["detail"])
                # C++/PYTHON CONTRACT: name a C++ export nothing wraps (dead
                # code / an unwired build) and a symbol Python expects that
                # the DLL lost - both are build problems, not runtime noise.
                _nat_tag = "ok"
                try:
                    _api = _nativeparser.api_report()
                    if _api.get("unwrapped"):
                        _nat_detail += (" | C++ without a Python wrapper: "
                                        + ", ".join(_api["unwrapped"][:4]))
                        _nat_tag = "warn"
                    if _api.get("missing"):
                        _nat_detail += (" | wrapper without a C++ export: "
                                        + ", ".join(_api["missing"][:4]))
                        _nat_tag = "warn"
                    # WRAPPED IS NOT WIRED: name every wrapper the running
                    # app never reaches, so a helper that is tested and
                    # correct but never called reads as exactly that -
                    # information, not a failure (the Python path covers
                    # those records, so this is an OK row with a note).
                    if _api.get("unreached"):
                        _nat_detail += (" | wrapped but not called at "
                                        "runtime: "
                                        + ", ".join(_api["unreached"][:6]))
                    # SAY WHEN THE LIST IS ONLY A GUESS. Without the export
                    # table the names come from scanning the DLL's bytes,
                    # where an ordinary string can look like an export, so
                    # "no wrapper is missing" is not a verified parity check
                    # in that case.
                    if _api.get("heuristic"):
                        _nat_detail += (" | export list read from the DLL "
                                        "bytes (heuristic)")
                        _nat_tag = "warn"
                except Exception:      # noqa: BLE001 - diagnostics only
                    pass
                _nat_reason = _nativeparser.last_reason()
                if _nat_reason:
                    _nat_detail += " | last fallback: " + _nat_reason
                # WHY THE PYTHON PATH RAN, COUNTED: a healthy helper that
                # declines every record and a helper that was never called
                # looked identical here. The kinds separate a normal
                # rejection (a hello the helper does not parse) from a real
                # problem (a raised call, an invalid native answer).
                try:
                    _fb = _nativeparser.fallback_report()
                except Exception:      # noqa: BLE001 - diagnostics only
                    _fb = {}
                if _fb:
                    _nat_detail += (" | Python path used: "
                                    + ", ".join(f"{k} {v}"
                                                for k, v in list(_fb.items())[:5]))
                    # a fault-shaped fallback is worth a WARN even when the
                    # self-test passes: the helper is answering wrong.
                    if _fb.get("call raised") or _fb.get("invalid native answer"):
                        _nat_tag = "warn"
                    if _fb.get("too fragmented"):
                        _nat_detail += (" (a native plan above "
                                        f"{hotpath.MAX_PLAN_PARTS} pieces is "
                                        "not used: the Python planner runs)")
                    if _fb.get("not lossless"):
                        # a native plan that did not reproduce the record it
                        # was built from: the Python planner replaced it.
                        _nat_detail += (" (a native plan that did not match "
                                        "its record was replaced by the "
                                        "Python planner)")
                # NO "frozen plans: N reused / M built" LINE. The plan cache
                # it reported (hotpath.plan) has no caller on the connection
                # path any more: fragment() gets the plan AND the parse from
                # one native call for every strategy, so tlsfrag.REMOVED the
                # only wrapper that used the cache. The counters could only
                # ever read 0 / 0, and a Diagnostics row that describes work
                # nothing performs is worse than no row at all.
                self._diag_result("Native parser",
                                  "OK" if _nat_tag == "ok" else "WARN",
                                  _nat_detail, _nat_tag)
            elif _nat_state == "refused":
                self._diag_result(
                    "Native parser", "Python fallback",
                    str(_nat_report.get("message") or "retired this session"),
                    "warn")
            elif _nat_state == "disabled":
                self._diag_result(
                    "Native parser", "Python fallback",
                    "disabled by HOOKIP_NATIVE - the pure-Python parser is "
                    "active (expected on this machine)", "info")
            elif _nat_state == "missing":
                self._diag_result(
                    "Native parser", "Python fallback",
                    "HookIPNative.dll not built/packaged for this run - "
                    "the pure-Python parser is active", "info")
            else:
                # corrupt / blocked / abi: an INSTALL problem the user can
                # fix, so it is a WARN with the exact remedy, not info
                _nat_warn = str(_nat_report.get("message") or "")
                if _nat_report.get("detail"):
                    _nat_warn += " [" + str(_nat_report["detail"]) + "]"
                self._diag_result("Native parser", "WARN", _nat_warn, "warn")
        except Exception as _nat_exc:   # noqa: BLE001 - diagnostic only
            self._diag_result("Native parser", "WARN",
                              f"check failed: {_nat_exc}", "warn")
        # VPN awareness in the report: RUNNING and INSTALLED are two
        # different facts (the old single line collapsed 'nothing'
        # running', 'probe failed' and 'not installed' into one).
        try:
            installed = vpndetect.installed()
        except Exception:
            installed = []
        try:
            vstate = vpndetect.detect()
        except Exception:
            vstate = None
        inst_txt = (", ".join(installed) if installed
                    else "none found in the uninstall/service registry")
        if vstate and vstate.get("mode") != "off":
            self._diag_result(
                "VPN", "info",
                f"{vstate.get('name') or vstate.get('kind')} - running "
                f"({vstate.get('detail')}) - " + vpndetect.why_text(vstate))
        elif vstate:
            self._diag_result(
                "VPN", "info",
                f"{vstate.get('name') or vstate.get('kind')} is installed "
                "but NOT running/connected - HookIP's SNI fragmentation "
                "and DoH apply as usual.")
        elif installed:
            self._diag_result(
                "VPN", "info",
                "no VPN is running right now - installed on this "
                "machine: " + inst_txt + ". HookIP's SNI fragmentation "
                "and DoH apply as usual.")
        else:
            self._diag_result(
                "VPN", "info",
                "no VPN is running and none was found installed (a "
                "failed detection probe would also land here). "
                "HookIP's SNI fragmentation and DoH apply as usual.")
        self._diag_result(
            "VPN installed", "info",
            f"installed on this machine (running or not): {inst_txt}.")
        import platform
        self._diag_result("Environment", "info",
                          f"HookIP {__version__}"
                          + (f" build {__build_id__}" if __build_id__ else "")
                          + f" · Python {sys.version.split()[0]} · "
                          f"{platform.system()} {platform.release()} ({platform.machine()})")
        try:
            _dm = getattr(self, "_display", {}) or {}
            _kind = "laptop" if _dm.get("portable") else "desktop PC"
            _mode = "compact" if _dm.get("compact") else "standard"
            self._diag_result(
                "Display", "info",
                f"{_dm.get('work_w', '?')}x{_dm.get('work_h', '?')} "
                f"work area · {round(float(_dm.get('scale', 1.0)) * 100)}% "
                "Windows scale"
                + ("" if _dm.get("scale_standard", True) else " (custom)")
                + f" · {_kind} · {_mode} layout")
        except Exception:  # noqa: BLE001 — diagnostics only
            pass
        try:
            from . import directlist as _dl
            self._diag_result(
                "DeepAI Code", "info",
                "always DIRECT (excluded from the tunnel/PAC/ProxyOverride): "
                + ", ".join(_dl.ALWAYS_DIRECT_SUFFIXES)
                + " — long-lived API/auth/download flows stay online "
                "while DeepAI is running.")
        except Exception:  # noqa: BLE001 — diagnostics only
            pass
        self._diag_result(
            "Coverage limits", "info",
            "The Windows system proxy covers WinINET apps (browsers and "
            "most desktop programs). It does NOT cover service-level "
            "WinHTTP apps (an admin can point them here with 'netsh "
            "winhttp set proxy'), packaged Store/UWP apps that Windows has "
            "not exempted from loopback isolation (an admin action; see "
            "the UWP row above), or apps that use their own proxy/DNS, "
            "QUIC/UDP or a VPN. CLI tools need Settings → 'Route CLI "
            "tools'.")
        try:
            from .perf import profile
            self._diag_result("Performance profile", "info", profile().describe())
        except Exception:
            pass
        # UWP/Store loopback isolation: the real cause of 'Microsoft apps
        # refuse to connect' through a local proxy. State it truthfully:
        # which packages are exempted, which installed ones are not, and the
        # exact admin command - never a sentence implying HookIP can route
        # an app that Windows holds out of loopback.
        try:
            from . import uwp as _uwp
            ex_list = _uwp.list_exemptions()
            if ex_list is None:
                self._diag_result(
                    "UWP/Store apps", "info",
                    "could not read the Windows loopback-exemption list, so "
                    "which Store apps can reach HookIP is unknown (this is "
                    "a reading failure, not 'none exempted').")
            else:
                # CACHED: enumerating installed packages spawns PowerShell
                # and takes hundreds of ms (measured 212 ms here, seconds
                # on a cold profile). Diagnostics gets opened repeatedly,
                # and this probe runs on the worker thread, so keep the
                # answer for a few minutes instead of re-spawning it.
                _now_u = time.monotonic()
                _cache = getattr(self, "_uwp_pkg_cache", None)
                if _cache is not None and _now_u - _cache[0] < 300.0:
                    pkgs = _cache[1]
                else:
                    pkgs = _uwp.list_packages()
                    self._uwp_pkg_cache = (_now_u, pkgs)
                iso, ex = _uwp.split_isolated(pkgs or [], ex_list)
                names = [n for n, _f in ex]
                self._diag_result(
                    "UWP/Store apps", "info" if ex else "warn",
                    f"{len(ex_list)} packaged app(s) are exempted from "
                    "Windows loopback isolation and can therefore use HookIP"
                    + (": " + ", ".join(names[:6])
                       + (f" +{len(names) - 6} more" if len(names) > 6 else "")
                       if names else "")
                    + ". This is a WINDOWS rule, not a HookIP setting: a "
                    "packaged app that is not exempted cannot connect to "
                    "127.0.0.1 by any means, so no local proxy (HookIP "
                    "included) can route it. The exemption is an admin "
                    "action and HookIP never asks for it.")
                if pkgs is None:
                    self._diag_result(
                        "UWP/Store apps (not exempted)", "info",
                        "the installed-package list could not be read, so "
                        "HookIP cannot name the Store apps that will bypass "
                        "it. The exemption list above is still accurate.")
                elif iso:
                    # STORE APPS, NOT SYSTEM RUNTIME: Windows ships ~100
                    # packaged components (Win32WebViewHost, Content-
                    # DeliveryManager, ...). Counting them as "apps that
                    # bypass HookIP" was a false-positive alarm; only
                    # third-party packages are user-meaningful.
                    store = [(n, f) for n, f in iso
                             if not _uwp.is_os_package(n, f)]
                    if store:
                        listed = ", ".join(n for n, _f in store[:8])
                        self._diag_result(
                            "UWP/Store apps (not exempted)", "warn",
                            f"{len(store)} installed Store app(s) are NOT "
                            "exempted from Windows loopback isolation and "
                            f"will bypass HookIP while it runs: {listed}"
                            + (f" +{len(store) - 8} more"
                               if len(store) > 8 else "")
                            + ". If one of them needs to go through HookIP, "
                            "an administrator can grant it a one-time "
                            "exemption (elevated PowerShell): "
                            f"{_uwp.advice(store[0][1])} (repeat per app). "
                            "It belongs to the PACKAGE, so it persists "
                            "across HookIP sessions and also lets that app "
                            "use any other local proxy.")
                    else:
                        self._diag_result(
                            "UWP/Store apps (not exempted)", "info",
                            "no installed Store app is held out of loopback: "
                            f"the {len(iso)} non-exempted packaged "
                            "component(s) are all part of Windows itself "
                            "(system runtime, not apps you installed), so "
                            "Windows' loopback rule costs no Store app here.")
        except Exception as exc:  # noqa: BLE001 — diagnostics only
            try:
                self.log.debug("UWP loopback probe failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:  # noqa: BLE001
                pass
        try:
            wpad = winproxy.read_wpad_detect()
            self._diag_result(
                "WPAD auto-detect", "info",
                ("Windows 'Automatically detect settings' is ON — HookIP "
                  "clears it while running (a network-published proxy "
                  "would otherwise override HookIP's manual proxy and "
                  "quietly bypass it); restored on Stop."
                  if wpad else
                  "Windows 'Automatically detect settings' is off — a "
                  "network-published WPAD proxy cannot bypass HookIP.")
                + (" (ON right now — HookIP is not running or the "
                    "network flag was re-enabled)" if wpad else ""))
        except Exception:
            pass
        try:
            env = winproxy._read_env_values()
            if env:
                # EXCLUDED LIST MATTERS: without it, NO_PROXY can only be
                # proven ours via the record, so this report called HookIP's
                # OWN list "set by something else" (it contains deepai.org,
                # which only HookIP writes). Pass the same inputs the
                # writer used.
                ours = {n: v for n, v in env.items()
                        if winproxy._is_our_env_value(
                            n, v, port=self.cfg.port,
                            recorded=winproxy._env_record(),
                            excluded=_cli_env_excluded(self.cfg),
                            extra=winproxy.env_system_bypass())}
                foreign = {n: v for n, v in env.items() if n not in ours}
                parts = []
                if ours:
                    parts.append("HookIP's CLI routing active: "
                                 + ", ".join(sorted(ours)))
                if foreign:
                    # NAME THE CONSEQUENCE, not just the value: a lone
                    # HTTP_PROXY means HTTPS_PROXY falls back to it (curl,
                    # git, npm, Python all do) while HookIP only writes
                    # HTTPS_PROXY - so the row must say that CLI traffic is
                    # NOT routed, instead of leaving a raw value to decode.
                    parts.append("set by something else: "
                                 + ", ".join(f"{n}={v}" for n, v
                                             in sorted(foreign.items())))
                    _both_foreign = ("HTTP_PROXY" in foreign
                                     and "HTTPS_PROXY" in foreign)
                    _other_proxy = [n for n in foreign
                                    if n not in ("HTTP_PROXY", "HTTPS_PROXY",
                                                 "NO_PROXY")]
                    if _both_foreign:
                        parts.append("HookIP did NOT override them - CLI "
                                     "tools keep using that proxy")
                    elif _other_proxy:
                        parts.append("HookIP does not write "
                                     + ", ".join(_other_proxy)
                                     + " - tools reading only that variable "
                                     "stay unrouted")
                    else:
                        parts.append("CLI routing is NOT fully active (a "
                                     "free variable is still routed)")
                # THE ROUTE ITSELF, NOT JUST THE VARIABLE NAMES: whether
                # every CLI tool really goes through HookIP is decided by
                # NO_PROXY, so the row reports what would switch it off.
                _np = str(env.get("NO_PROXY", "") or "")
                if "HTTP_PROXY" in ours or "HTTPS_PROXY" in ours:
                    _toks = [t.strip().lower() for t in _np.split(",") if t.strip()]
                    if "*" in _toks:
                        parts.append("NO_PROXY=* turns CLI routing OFF")
                    elif any(t.lstrip(".") in winproxy._PUBLIC_TLDS
                             for t in _toks if not t.startswith("*")):
                        parts.append(
                            "NO_PROXY contains a top-level domain - CLI "
                            "tools bypass HookIP for every site under it")
                    _n_direct = len([t for t in _toks if t not in
                                     winproxy._DOT_FORMS])
                    parts.append(f"{_n_direct} host pattern(s) go direct")
                self._diag_result("CLI env proxy", "info", " · ".join(parts))
            else:
                self._diag_result("CLI env proxy", "info",
                                  "HTTP_PROXY/HTTPS_PROXY unset in the user "
                                  "environment (the CLI-tool routing setting "
                                  "is " + ("on" if self.cfg.env_proxy
                                            else "off") + ")")
        except Exception:
            pass
        try:
            from . import dataguard
            from .config import APP_DIR          # BUGFIX: referenced below but
                                                 # only ever imported inside
                                                 # __init__ — when hardening had
                                                 # failed, the NameError was
                                                 # swallowed and the whole 'Data
                                                 # protection' diagnostic row
                                                 # silently vanished
            log_files = [n for n in (os.listdir(self._log_dir)
                                     if os.path.isdir(self._log_dir) else [])
                         if n.startswith("hookip_") and (n.endswith(".hlog") or n.endswith(".log"))]
            n_enc = sum(1 for n in log_files if n.endswith(".hlog"))
            n_plain = len(log_files) - n_enc
            # leftover migration claims still hold PLAINTEXT on disk —
            # they used to be invisible in this count
            n_migrating = sum(1 for n in (os.listdir(self._log_dir)
                              if os.path.isdir(self._log_dir) else [])
                              if n.endswith(".log.migrating"))
            cfg_enc = (not os.path.exists(SETTINGS_PATH)) or dataguard.is_encrypted_file(
                SETTINGS_PATH, dataguard.CFG_MAGIC)
            acl_ok = getattr(self, "_dg_acl_ok", False) or dataguard.acl_is_hardened(APP_DIR)
            # the key MODE is part of the truth: a degraded session writes
            # with the LEGACY static entropy (public in the repo) — the
            # user must know that, not read a green 'protected' row
            try:
                key_mode = ("per-install key" if dataguard.using_per_install_key()
                            else "legacy entropy (registry unavailable)")
            except Exception:
                key_mode = "unknown"
            degraded = getattr(self.cfg, "degraded", False)
            try:
                reg_acl = dataguard.key_acl_is_hardened()
            except Exception:
                reg_acl = False
            acl_all_ok = acl_ok and reg_acl is not False
            if (n_plain == 0 and cfg_enc and acl_all_ok and not n_migrating
                    and not degraded):
                self._diag_result(
                    "Data protection", "OK",
                    f"logs encrypted {n_enc}/{len(log_files)} · settings "
                    f"encrypted ({key_mode}, split across registry + "
                    "data folder) · folder + key registry locked to your "
                    "account · limits: same-user software with BOTH "
                    "halves can still reverse DPAPI; old plaintext may "
                    "persist in free disk space, OneDrive history and "
                    "backups")
            else:
                missing = []
                if n_plain:
                    missing.append(f"{n_plain} plaintext log(s) pending encryption")
                if n_migrating:
                    missing.append(f"{n_migrating} migration claim file(s) "
                                   "still hold plaintext")
                if not cfg_enc:
                    missing.append("settings stored as plaintext")
                if not acl_ok:
                    missing.append("folder ACL default")
                if reg_acl is False:
                    # the recurring WARN used to have no reason anywhere:
                    # name WHY this session's hardening attempt failed
                    # (security software reverting ACLs, SID ambiguity,
                    # rollback after a lockout probe, …)
                    _why = dataguard.key_acl_fail_reason()
                    missing.append("key registry ACL default"
                                   + (f" ({_why})" if _why else ""))
                if degraded or key_mode != "per-install key":
                    missing.append(f"encryption key: {key_mode}")
                self._diag_result("Data protection", "WARN",
                                  " · ".join(missing) + " — retry on next start", "warn")
        except Exception:
            pass
        # anti-tamper: debugger attached to THIS process, or known RE
        # tools on the machine (x64dbg/x32dbg can dump memory and reach
        # the encryption key — say so instead of staying silent)
        try:
            t_attached, t_tools = getattr(self, "_antitamper_state", (False, []))
            if t_attached:
                self._diag_result(
                    "Anti-tamper", "WARN",
                    "debugger ATTACHED to HookIP — memory incl. key "
                    "material is visible to it; detach and restart",
                    "warn")
            elif t_tools:
                self._diag_result(
                    "Anti-tamper", "WARN",
                    "RE tool(s) running on this machine: " +
                    ", ".join(sorted(t_tools)) + " — they can inspect "
                    "HookIP memory", "warn")
            else:
                self._diag_result(
                    "Anti-tamper", "OK",
                    "no debugger attached · no RE tools running"
                    + (" · last process sweep FAILED (result may be "
                       "stale)" if antidebug.sweep_failed() else ""))
        except Exception:
            pass
        cur = winproxy.read_current()
        self._diag_result("System proxy", "info", winproxy.describe(cur, self.pac_token))
        # LAST RESTORE, BEFORE vs AFTER: the comparison a bug report needs.
        # It is in the copyable Diagnostics report on purpose - "I pressed
        # Restore and something broke" becomes two exact strings and the
        # field-level diff.
        try:
            _cmp = getattr(self, "_last_restore_compare", None)
            if _cmp:
                _chg = _cmp.get("changed") or []
                self._diag_result(
                    "Last restore",
                    "info" if _cmp.get("restored") else "warn",
                    f"before: {_cmp.get('before', '')} | "
                    f"after: {_cmp.get('after', '')} | "
                    + ("changed: " + "; ".join(_chg) if _chg
                       else "nothing had to change"))
        except Exception:      # noqa: BLE001 - diagnostics only
            pass
        # stale-proxy detection: registry points at HookIP while we're off
        if not self.running and winproxy._is_ours(cur, self.cfg.port, self.pac_token):
            port_s = f"127.0.0.1:{self.cfg.port}"
            stale = (winproxy.has_backup() or
                     port_s in str(cur.get("ProxyServer") or "") or
                     port_s in str(cur.get("AutoConfigURL") or ""))
            if stale:
                self._diag_result("Stale proxy detected", "WARN",
                                  "Windows still routes traffic through a HookIP "
                                  "port nobody is listening on — press '↻ Restore "
                                  "internet' to fix", "warn")
        _wd_live = self.watchdog.alive()
        self._diag_result(
            "Crash protection",
            "active" if _wd_live else "inactive",
            (f"{self.watchdog.watchers()} watchdog process(es) · "
             "heartbeat monitored") if _wd_live else
            # a bare "inactive" reads like a failure; it is by DESIGN while
            # the proxy is stopped (nothing to restore, no RunOnce belt)
            ("standby — watchdogs and the RunOnce reset only run while the "
             "proxy is ON (press Start)" if not self.running else
             "NOT running while the proxy is on — crash protection is "
             "degraded; press Stop then Start to re-arm it"),
            "info")
        # runtime memory health: the bounded caches should show sane sizes
        # SNAPSHOT self.proxy ONCE: a Stop during the diagnostic cleared it
        # on the main thread and the second read could hit None (the same
        # race _diag_tunnel already guards against)
        proxy = self.proxy
        if proxy:
            pos, neg = proxy.resolver.cache_stats()
            self._diag_result("Runtime state", "info",
                              f"DNS cache {pos}+{neg} entries · strategy memory "
                              f"{len(proxy._strat_pref)} hosts · "
                              f"{self.stats.totals()[1]} connections open")
        net_up = str(getattr(self.cfg, "upstream_proxy", "") or "")
        self._diag_result("Network proxy", "info",
                          f"tunneling through the network's own proxy "
                          f"({winproxy.mask_proxy(net_up)})"
                          if net_up else "none — direct connections allowed")
        # PYTHON IS NOT A REQUIREMENT — and the report should say so,
        # because the packager's own launch-failure dialog ("Failed to
        # load Python DLL … python315.dll" for a path under %TEMP%\_MEI…)
        # reads like a missing Python install. It is HookIP's own runtime
        # that the antivirus removed from the freshly unpacked folder.
        self._diag_result(
            "App runtime", "info",
            "self-contained (no Python, no installer, "
            + ("one-file build)" if getattr(sys, "frozen", False)
               else "source run — this report describes the checkout, not "
                    "the shipped exe)"))
        try:
            from .doh import _TRUST_STATE
            _roots = {"ok": "loaded", "empty": "NONE loadable (fresh or "
                     "stripped image) — DoH uses the pinned roots and an "
                     "unverified channel to the built-in resolvers",
                     "unknown": "not measured yet"}.get(
                         _TRUST_STATE, _TRUST_STATE)
            self._diag_result("Certificate store", "info",
                              f"Windows roots {_roots}")
        except Exception as exc:   # noqa: BLE001 — diagnostic only
            self._diag_result("Certificate store", "info",
                              f"unavailable ({type(exc).__name__})")
        # antivirus (helps interpret Defender false positives)
        try:
            ps = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "$s = Get-MpComputerStatus; "
                 "Write-Output ('enabled=' + $s.AntivirusEnabled); "
                 "Write-Output ('sig=' + $s.AntivirusSignatureVersion); "
                 "Write-Output ('updated=' + $s.AntivirusSignatureLastUpdated); "
                 "$d = Get-MpThreatDetection | Where-Object { $_.Resources -like '*HookIP*' }; "
                 "Write-Output ('hookip_detections=' + ($d | Measure-Object).Count)"],
                capture_output=True, text=True, timeout=20, creationflags=0x08000000)
            info = dict(line.split("=", 1) for line in ps.stdout.strip().splitlines() if "=" in line)
            if info.get("enabled") == "True":
                det = str(info.get("hookip_detections", "0") or "0")
                _base = (f"enabled · definitions {info.get('sig', '?')} "
                         f"(updated {info.get('updated', '?')}) · "
                         f"{det} past HookIP detection(s)")
                if det.isdigit() and int(det) > 0:
                    # A COUNT WITHOUT A NEXT STEP IS A DEAD END: the same
                    # unsigned one-file exe is re-flagged on every new build,
                    # so the number says "check me", not "you are infected".
                    _base += (" — those are for earlier builds of this "
                              "same file; if a feature stops working, add "
                              "the HookIP.exe folder as a Defender "
                              "exclusion (Settings > Virus & threat "
                              "protection > Exclusions)")
                self._diag_result("Windows Defender", "info", _base)
            else:
                self._diag_result("Windows Defender", "info", "antivirus disabled or not found")
        except (OSError, subprocess.SubprocessError) as exc:
            self._diag_result("Windows Defender", "info", f"status unavailable ({type(exc).__name__})")

    def _diag_dns(self, ui_frag=None):
        self._diag_section("DNS resolvers (DNS-over-HTTPS)")
        # deferred imports (exe load speed): the DoH machinery is only
        # needed when the user actually runs a DNS diagnostic
        import ssl
        from .doh import (RESOLVERS, RESOLVER_ALTS, ResolveError,
                          _DoHConn)
        # NO Tk fallback: _diag_dns always runs on the worker — use the
        # captured ui_frag (main thread) or the config value only
        frag = ui_frag if ui_frag is not None else max(1, self.cfg.fragment_size)
        _res = getattr(self.proxy, "resolver", None) if self.proxy else None
        _up = (_res._doh_upstream() if _res is not None else
               str(getattr(self.cfg, "upstream_proxy", "") or ""))
        query = dnsmsg.encode_query("example.com")
        ok_count = 0
        for name, host, ip in RESOLVERS:
            t0 = time.time()
            try:
                # the RUNNING resolver tries the alternate anycast IP when
                # the well-known one is firewalled (Umbrella-style networks
                # block 1.1.1.1/8.8.8.8 but leave 1.0.0.1/8.8.4.4 open) —
                # diagnostics used to dial ONLY the primary: on such a
                # network the report said FAIL for a resolver HookIP was
                # actually USING successfully through the alternate
                conn = None
                used_ip = ip
                cand_err = None
                for cand in [ip] + RESOLVER_ALTS.get(name, []):
                    try:
                        try:
                            conn = _DoHConn(cand, host, timeout=4, chunk=frag,
                                            validate_by_ip=True,
                                            upstream=_up)
                        except ssl.SSLCertVerificationError:
                            # the resolver's cert has no IP SAN — retry with
                            # the hostname SNI instead of reporting a flat
                            # FAIL (the direct construction had NO fallback
                            # at all)
                            conn = _DoHConn(cand, host, timeout=4, chunk=frag,
                                            validate_by_ip=False,
                                            upstream=_up)
                        except ssl.SSLError as _se:
                            # Same SNI-less alert fallback as Resolver._new_conn:
                            # a resolver that rejects an SNI-less handshake
                            # with UNRECOGNIZED_NAME/handshake_failure is not
                            # "unreachable" and may work with hostname SNI.
                            _reason = str(getattr(_se, "reason", "") or "")
                            if not ("ALERT" in _reason.upper()
                                    or "UNRECOGNIZED" in _reason.upper()
                                    or "HANDSHAKE_FAILURE" in _reason.upper()):
                                raise
                            conn = _DoHConn(cand, host, timeout=4, chunk=frag,
                                            validate_by_ip=False,
                                            upstream=_up)
                        used_ip = cand
                        break
                    except ssl.SSLCertVerificationError:
                        # cert verification fails IDENTICALLY on every IP of
                        # the resolver (same chain) — alternates cannot help
                        raise
                    except (OSError, ResolveError) as exc:
                        cand_err = exc
                        conn = None
                if conn is None:
                    raise cand_err or ResolveError("no reachable endpoint")
                try:
                    resp = conn.request(host, query)
                    rcode, answers = dnsmsg.parse_response(resp)
                    ips = dnsmsg.extract_ips(answers, 1)
                    # (the per-resolver rows are emitted by
                    # _diag_dns_trust under the verdict they belong to;
                    # here only the pass count is kept)
                    if rcode == 0 and ips:
                        ok_count += 1
                finally:
                    conn.close()
            except Exception as exc:  # noqa: BLE001
                # one unreachable endpoint is already in the verdict block
                # below; never leave a bare exception row above it
                self.log.debug(f"DNS probe of {name}: {exc}")
        # WHAT EVERY METHOD ACTUALLY ANSWERS: reachability alone cannot see
        # a resolver that "stops or ignores" (a block page, a sinkhole, a
        # rewritten wire). This proves it, states which methods may be
        # trusted and lists every endpoint under its verdict - one set of
        # rows, so a fresh run can never leave a stale verdict beside it.
        try:
            self._diag_dns_trust(ui_frag, _up)
        except Exception as exc:   # noqa: BLE001 — diagnostic only
            self._diag_result("Trusted DNS methods", "error",
                              f"{ok_count}/{len(RESOLVERS)} reachable, but "
                              f"the method check failed "
                              f"({type(exc).__name__}: {exc})", "fail")
        # WHAT THE DEVICE IS FILTERED BY: the resolver's own view of the
        # machine (filter product address, NRPT policy rules, the Windows
        # DoH policy). A blocked site then points at the device instead of
        # at HookIP, and "no admin can change this" is said out loud.
        try:
            _found, _prod, _rules, _sysdoh = self._filter_dns_env()
            _bits = []
            if _prod:
                _bits.append(_prod + (f" ({', '.join(_found[:2])})"
                                       if _found else ""))
            elif _found:
                _bits.append("Cisco Umbrella/OpenDNS ("
                             + ", ".join(_found[:2]) + ")")
            if _rules:
                _bits.append(f"{len(_rules)} Windows policy DNS rule(s): "
                             + "; ".join(_rules[:2]))
            if _sysdoh:
                _bits.append(f"Windows DoH policy ({_sysdoh})")
            _res = getattr(self.proxy, "resolver", None) if self.proxy else None
            if _res is not None and getattr(_res, "_network_intercepted",
                                             False):
                _bits.append("plaintext answers were block pages this "
                             "session (port 53 is rewritten here)")
            self._diag_result(
                "Filtering", "warn" if _bits else "ok",
                "; ".join(_bits) if _bits else
                "no filtering DNS product, DNS policy rule or DoH policy "
                "found on this machine", "warn" if _bits else "ok")
        except Exception as exc:   # noqa: BLE001 — diagnostic only
            self._diag_result("Filtering", "info",
                              f"unavailable ({type(exc).__name__})", "info")
        self._diag_admin_limits()
        # per-domain secure-DNS bypass visibility: domains where secure DNS
        # could not answer and the resolver now goes straight to plaintext
        proxy = self.proxy
        res = getattr(proxy, "resolver", None) if proxy else None
        self._diag_doh_bypass(res)

    # the trust block's summary row, so a rerun can clear its stale rows
    _TRUST_HEAD = "Trusted DNS methods"

    def _diag_dns_trust(self, frag, upstream):
        """Prove which DNS method may be trusted here, then say it.

        See hookip.doh.DnsMethodTrust: every method is judged by its
        ANSWERS (a fresh DoH answer is the reference), so a resolver that
        stops or ignores - a block page, a sinkhole, a rewritten wire, an
        HTTP 403 - is named instead of being counted as reachable. Every
        answer is about ONE well-known probe name (example.com), so a row
        never reads like a claim about the user's own traffic."""
        from .doh import (TCP_DNS_FALLBACKS, UDP_DNS_LAST_RESORT, TRUSTED,
                          UNTRUSTED, UNCHECKED, _REASON_TEXT,
                          trust_of_network)
        _tag_of = App._tag_of
        _reason = (lambda v: _REASON_TEXT[v] if v in _REASON_TEXT
                   else str(v))
        self._trust_seen = set()
        trust = trust_of_network(log=None, chunk=frag, upstream=upstream,
                                  budget=5.0)
        verd = trust._verdicts
        plain_v, plain_w = verd.get("plain", (UNCHECKED, "skipped"))
        sys_v = verd.get("system", (UNCHECKED, "skipped"))[0]
        doh_v, doh_w = verd.get("doh", (UNCHECKED, "skipped"))
        by = trust._truth_from or ""
        truth = ", ".join(trust._truth_ips[:2])
        if plain_v == UNTRUSTED:
            plain_txt = ("plaintext DNS on this network REWRITES ANSWERS ("
                         + _reason(plain_w) + ") - HookIP refuses those")
        elif plain_v == TRUSTED:
            plain_txt = "plaintext DNS may be trusted on this network"
        else:
            plain_txt = ("plaintext DNS gave no answer (port 53 blocked or "
                         "the network is down)")
        if doh_v == TRUSTED:
            doh_txt = (f"DNS-over-HTTPS may be trusted ({truth} via {by})"
                       if by and truth else
                       "DNS-over-HTTPS may be trusted")
        elif doh_v == UNTRUSTED:
            doh_txt = ("no DNS-over-HTTPS endpoint answers honestly ("
                       + _reason(doh_w) + ")")
        else:
            doh_txt = "DNS-over-HTTPS did not answer (blocked or down)"
        pieces = [plain_txt]
        if sys_v == UNTRUSTED:
            pieces.append("Windows' own resolver answers wrongly too")
        pieces.append(doh_txt)
        tag = ("fail" if plain_v == UNTRUSTED or doh_v == UNTRUSTED
               else "ok" if (plain_v == TRUSTED and doh_v == TRUSTED)
               else "warn")
        self._trust_seen.add(self._TRUST_HEAD)
        self._diag_result(self._TRUST_HEAD, doh_v, " · ".join(pieces), tag)
        # the rows it judges, under it (a fresh run clears the stale ones)
        for (m, label, v, why) in trust.rows():
            if m == "doh":
                row = self._doh_row(label)
                self._trust_seen.add(row)
                self._diag_result(row, v, _reason(why) if why else
                                  "answered honestly", _tag_of(v))
        ip = trust._device_ip
        if ip:
            why = trust._device_why or ""
            self._trust_seen.add("Device DNS resolver")
            self._diag_result("Device DNS resolver", trust._device_state,
                              f"{ip} over port 53"
                              + (f" - {why}" if why else
                                 " - the same wire answers it"),
                              _tag_of(trust._device_state))
        for (m, label, v, why) in trust.rows():
            if m in ("plain", "system"):
                row = f"{label} (method)"
                self._trust_seen.add(row)
                self._diag_result(row, v, _reason(why) if why else
                                  "answered honestly", _tag_of(v))
        p53 = ("plaintext DNS port 53: open" if plain_v != UNCHECKED
               else "plaintext DNS port 53: no answer (blocked or down)")
        p443 = ("DNS-over-HTTPS port 443: open" if doh_v != UNCHECKED
                else "DNS-over-HTTPS port 443: no answer (blocked)")
        self._trust_seen.add("DNS method ports")
        self._diag_result("DNS method ports", "info",
                          f"{p53} · {p443} · "
                          f"{len(TCP_DNS_FALLBACKS)} public plaintext "
                          f"servers, {len(UDP_DNS_LAST_RESORT)} UDP", "info")

    @staticmethod
    def _fit_diag_cols(app):
        """Give every column its measured width, or offer a sideways bar.

        Called ~80 ms after a resize (and once at build). It never clips a
        Check or Result value on purpose: when the tree cannot hold the
        three widths, the table keeps them and scrolls sideways - the pane
        wheel answers Shift/Alt over the whole tab, and the bar names the
        gesture."""
        try:
            tree = getattr(app, "diag_tree", None)
            if tree is None:
                return None
            need = getattr(app, "_diag_col_need", None) or {}
            if not need:
                return None
            avail = tree.winfo_width()
            if avail <= 1:          # not mapped yet: the next <Configure>
                return None
            total = int(need["check"]) + int(need["result"])
            fit = avail - float(need["details"]) >= total
            tree.column("check", width=int(need["check"]),
                        minwidth=int(need["check"]))
            tree.column("result", width=int(need["result"]),
                        minwidth=int(need["result"]))
            tree.column("details", width=int(need["details"]),
                        minwidth=min(int(need["details"]),
                                     max(120, avail - total)),
                        stretch=True)
            sb = getattr(app, "_diag_sb_x", None)
            if sb is not None:
                if fit:
                    sb.pack_forget()
                elif not sb.winfo_ismapped():
                    sb.pack(side="bottom", fill="x")
            return fit
        except Exception:      # noqa: BLE001 - a layout pass never raises
            return None

    @staticmethod
    def _doh_row(name):
        """The row title of a resolver inside the trust block."""
        return f"DNS-over-HTTPS endpoint · {name}"

    @staticmethod
    def _tag_of(verdict):
        """Treeview colour tag for a trust verdict."""
        return {"trusted": "ok", "untrusted": "fail"}.get(str(verdict),
                                                            "warn")

    def _diag_doh_bypass(self, res):
        """Which domains are currently force-ignored for secure DNS —
        silent filtering is a bug, so the report names them."""
        if res is None:
            # the resolver is per-session: the list only exists while the
            # proxy runs. Say that, instead of an imperative that reads like
            # the DNS tests above contradict it (they DO run stopped).
            self._diag_result("DoH bypassed domains", "skipped",
                              "no session resolver — the force-ignore list "
                              "is built per session (press Start)", "info")
            return
        items = res.doh_bypass_snapshot()
        try:
            st = res.secure_dns_status()
        except Exception:          # noqa: BLE001 - a report never breaks
            st = {}
        if items:
            shown = ", ".join(h for h, _r in items[:3])
            self._diag_result(
                "DoH bypassed domains", "WARN",
                f"{len(items)} force-ignored (secure DNS had no answer, "
                f"plaintext DNS did): {shown}", "warn")
        elif st.get("degraded") or st.get("plaintext_fallbacks"):
            # THE BYPASS LIST IS NOT THE WHOLE PICTURE: public plaintext
            # fallbacks are deliberately never added to it, so an empty
            # list during a DoH outage used to print "every domain
            # answered via secure DNS" - the report contradicted the badge.
            self._diag_result(
                "DoH bypassed domains", "WARN",
                "no force-ignored domain, but secure DNS is DEGRADED: "
                f"{int(st.get('plaintext_fallbacks') or 0)} lookup(s) were "
                "served by plaintext DNS (DoH unreachable on this network)",
                "warn")
        else:
            self._diag_result("DoH bypassed domains", "OK",
                              "none — every domain answered via secure "
                              "DNS", "ok")

    def _diag_tunnel(self):
        self._diag_section("End-to-end tunnel through HookIP")
        # snapshot BEFORE the checks: Stop during the test clears
        # self.proxy on the main thread — reaching back into it below
        # (locks/detail) could hit None mid-diagnostic
        proxy = self.proxy
        if not (self.running and proxy):
            self._diag_result("Tunnel test", "skipped", "start the proxy first", "info")
            return
        ok_count = 0
        sites = ("github.com", "wikipedia.org", "www.gnu.org")
        for site in sites:
            t0 = time.time()
            try:
                result = self._tunnel_test(site, 443)
                if result:
                    ok_count += 1
                    self._diag_result(f"{site}:443", "OK",
                                      f"{time.time()-t0:.2f}s · {result}", "ok")
                else:
                    self._diag_result(f"{site}:443", "FAIL", "no HTTP response", "fail")
            except Exception as exc:  # noqa: BLE001
                self._diag_result(f"{site}:443", "FAIL",
                                  f"{time.time()-t0:.2f}s · {exc}", "fail")
        # Steam-style patterns that used to break apps:
        try:
            result = self._big_head_test()
            code = _big_head_status(result)
            if 200 <= code < 400:
                self._diag_result("Big-cookie request (Steam-style)", "OK",
                                  f"{result} — huge cookie heads no longer "
                                  "truncate", "ok")
                ok_count += 1
            else:
                # FALSE-POSITIVE FIX: the row used to report OK for ANY
                # parsed response — the wild report showed a 413
                # 'header-line too large' from the network's middlebox
                # presented as 'OK — huge cookie heads no longer
                # truncate' and counted in the 5/5 summary. A parsed
                # 4xx/5xx actually proves the non-truncation (a
                # truncated request could not elicit a parsed status)
                # but the request itself was REJECTED — say so, and do
                # not count it as passed.
                self._diag_result(
                    "Big-cookie request (Steam-style)", "info",
                    "header forwarded intact (no truncation) — the "
                    "upstream/middlebox answered "
                    + (result.split("\r\n", 1)[0][:100] if result else "?")
                    + " — its own header limit, not HookIP", "info")
        except Exception as exc:  # noqa: BLE001
            self._diag_result("Big-cookie request (Steam-style)", "FAIL",
                              str(exc)[:120], "fail")
        try:
            result = self._ip_connect_test()
            self._diag_result("IP-literal CONNECT (Steam CDN-style)", "OK",
                              f"{result} — connecting by IP works", "ok")
            ok_count += 1
        except Exception as exc:  # noqa: BLE001
            self._diag_result("IP-literal CONNECT (Steam CDN-style)", "FAIL",
                              str(exc)[:120], "fail")
        n = len(sites) + 2
        self._diag_result("Tunnel summary", f"{ok_count}/{n} passed", "",
                          "ok" if ok_count == n else ("warn" if ok_count else "fail"))
        # last-tunnel detail straight from the running proxy
        with proxy._detail_lock:
            detail = dict(proxy._tunnel_detail)
            if detail:
                best = sorted(detail.items(), key=lambda kv: kv[1][4])[:3]
                self._diag_result("Last tunnels", "info",
                                  " · ".join(f"{_short_tunnel_host(h)} {v[4]:.0f}ms via {v[0]} "
                                             f"(dns {v[1]:.0f}+conn {v[2]:.0f}ms, {v[3]} seg)"
                                             for h, v in best), "info")

    def _big_head_test(self):
        """Plain-HTTP request with a Steam-sized Cookie head (~40 KB).
        The old 32 KB read cap truncated this into a malformed upstream
        request — the 'Steam sometimes refuses' bug."""
        local_port = self.cfg.port   # only reached while running; cfg.port is
                             # authoritative and avoids a bg-thread Tk read
        cookie = "; ".join(f"session{i}=" + ("x" * 96) for i in range(500))
        req = (f"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
               f"Cookie: {cookie}\r\nConnection: close\r\n\r\n").encode()
        assert len(req) > 40000, "test header not big enough"
        with socket.create_connection(("127.0.0.1", local_port), timeout=15) as s:
            s.sendall(req)
            resp = b""
            while b"\r\n\r\n" not in resp:
                part = s.recv(4096)
                if not part:
                    break
                resp += part
            if not resp:
                raise OSError("proxy closed without a response")
            return resp.split(b"\r\n", 1)[0].decode(errors="replace")

    def _ip_connect_test(self):
        """Steam CDNs often CONNECT by literal IP with the SNI carrying the
        name. Mimic that end-to-end: resolve via the proxy's DoH, CONNECT to
        the IP, then TLS with the real hostname."""
        local_port = self.cfg.port   # only reached while running; cfg.port is
                             # authoritative and avoids a bg-thread Tk read
        import ssl   # deferred (exe load speed)
        host = "github.com"
        ips = self.proxy.resolver.resolve(host) if self.proxy else [socket.gethostbyname(host)]
        with socket.create_connection(("127.0.0.1", local_port), timeout=10) as s:
            s.sendall(f"CONNECT {ips[0]}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                part = s.recv(4096)
                if not part:
                    raise OSError("proxy closed")
                resp += part
            if b" 200 " not in resp.split(b"\r\n", 1)[0]:
                raise OSError(resp.split(b"\r\n", 1)[0].decode(errors="replace"))
            ctx = ssl.create_default_context()
            tls = ctx.wrap_socket(s, server_hostname=host)
            try:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: " + host.encode() +
                            b"\r\nUser-Agent: Mozilla/5.0 HookIP-diag\r\n"
                            b"Connection: close\r\n\r\n")
                return tls.recv(256).split(b"\r\n", 1)[0].decode(errors="replace")
            finally:
                tls.close()

    def _diag_report_text(self):
        """The plain-text diagnostic report (clipboard content). Pure
        over _diag_results so an EMPTY result list is testable:
        header only."""
        lines = [f"HookIP {__version__} diagnostic report — "
                 f"{time.strftime('%Y-%m-%d %H:%M:%S')}"]
        for section, check, result, details in self._diag_results:
            if section and not check:
                lines.append(f"\n== {section} ==")
            elif check:
                lines.append(f"  {check:<24} {result:<8} {details}")
        return "\n".join(lines)

    def _copy_diag_report(self):
        _t = time.perf_counter()
        text = self._diag_report_text()
        self._perf_slow("Copy-report text build",
                        (time.perf_counter() - _t) * 1000.0)
        self._copy_text_ui(text, "Diagnostic report copied to clipboard.")

    def _diag_build_report(self):
        """Write the redacted INFO+ bundle locally (no upload)."""
        try:
            from . import diagbundle
            # SAME CONTEXT AS THE AUTOMATIC ONE: a manual bundle made during
            # a bad session must carry the same machine/state snapshot, and
            # a support request usually follows a restart - include the
            # previous session tail when there is one.
            _extra = []
            _prev = self._previous_session_tail()
            if _prev:
                _extra.append(("previous session log (tail)", _prev))
            path = diagbundle.build_bundle(
                self.log, self.cfg,
                os.path.join(os.path.dirname(self._log_dir), "reports"),
                extra_logs=_extra)
            diagbundle.prune_bundles(
                os.path.join(os.path.dirname(self._log_dir), "reports"))
            if path:
                self.log.ok("Diagnostic bundle written (redacted "
                            f"INFO+): {path}"
                            + (" - includes the previous session's last "
                               "lines." if _extra else ""))
                try:
                    notify.notify("HookIP — report bundle ready",
                                  "A redacted INFO+ bundle was saved "
                                  f"to {os.path.dirname(path)}.",
                                  timeout_s=15, expiration_min=60)
                except Exception:
                    pass
            else:
                self.log.warn("Diagnostic bundle could not be written "
                              "— check disk space/permissions.")
        except Exception as exc: # noqa: BLE001
            self.log.warn(f"Diagnostic bundle failed: "
                          f"{type(exc).__name__}: {exc}")

    def _tunnel_test(self, host, port):
        """Drive a real CONNECT + TLS handshake through our own proxy.
        Returns the response line PLUS a timing breakdown (CONNECT / TLS /
        first byte) so a slow stage is visible in diagnostics."""
        import ssl   # deferred (exe load speed)
        local_port = self.cfg.port   # only reached while running; cfg.port is
                             # authoritative and avoids a bg-thread Tk read
        t_connect = t_tls = t_ttfb = 0.0
        t0 = time.time()
        with socket.create_connection(("127.0.0.1", local_port), timeout=10) as s:
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                part = s.recv(4096)
                if not part:
                    raise OSError("proxy closed")
                resp += part
            t_connect = time.time() - t0
            if b" 200 " not in resp.split(b"\r\n", 1)[0]:
                raise OSError(resp.split(b"\r\n", 1)[0].decode(errors="replace"))
            t1 = time.time()
            ctx = ssl.create_default_context()
            tls = ctx.wrap_socket(s, server_hostname=host)
            t_tls = time.time() - t1
            try:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: " + host.encode() +
                            b"\r\nUser-Agent: Mozilla/5.0 HookIP-diag\r\n"
                            b"Connection: close\r\n\r\n")
                data = tls.recv(512)
                t_ttfb = time.time() - t1
                line = data.split(b"\r\n", 1)[0].decode(errors="replace")
                return (f"{line} · connect {t_connect:.2f}s · tls {t_tls:.2f}s · "
                        f"first byte {t_ttfb:.2f}s")
            finally:
                tls.close()

    def _handle_suspend(self, source="broadcast", gap=0.0):
        """PBT_APMSUSPEND: the laptop lid is closing / the machine is going
        to sleep. Restore the system proxy NOW and leave HookIP stopped —
        otherwise Windows points at a frozen local listener until the
        resume drift check catches up (the reported 'no internet after
        closing the lid'). Runs on the Tk main thread.

        THE GAP WATCHER ALSO CALLS THIS, AFTER THE SLEEP: the machine can
        suspend without delivering PBT_APMSUSPEND (the log shows a 57 min
        sleep whose only trace was the watcher's wake line, with the proxy
        still engaged through it). Waking with the proxy still engaged
        means every app on the machine spent the sleep pointing at a
        paused listener, so the same restore is applied then — the honest
        report is "detected after a N s pause", not "before suspend".
        """
        if source != "broadcast":
            try:
                self.log.info(
                    f"Sleep detected after a {float(gap or 0.0):.0f} s pause "
                    "(no power broadcast) — restoring the system proxy.")
            except Exception:      # noqa: BLE001 - logging only
                pass
        if getattr(self, "_close_done", False):
            return
        if not getattr(self, "running", False):
            return
        if source == "broadcast":
            try:
                self.log.info("Sleep / lid close detected — restoring the "
                              "system proxy before suspend…")
            except Exception:
                pass
        self._sleep_suspend_at = time.monotonic()
        # REMEMBER THAT THE USER DID NOT PRESS STOP: the resume path uses
        # this to offer the proxy back instead of assuming "they want it off".
        self._sleep_stopped_at = time.time()
        try:
            self.stop_proxy(tell_user=False)
            self._sleep_restored = True
            try:
                self.log.ok("Internet restored before sleep. HookIP is "
                            "stopped; press Start after resume.")
            except Exception:
                pass
        except Exception as exc:   # noqa: BLE001 — suspend must not crash
            self._sleep_restored = False
            try:
                self.log.error("Sleep restore failed: "
                               f"{type(exc).__name__}: {exc} — use 'Restore "
                               "internet' after resume.")
            except Exception:
                pass

    def _handle_resume(self, source="broadcast", gap=0.0):
        """PBT_APMRESUMEAUTOMATIC/SUSPEND: only report when this sleep
        actually restored an engaged proxy; a machine that was already
        stopped does not need a resume lecture.

        COMBINED WAKE-UP RECOVERY: a resume also invalidates what the app
        learned about the old network (DoH pool keep-alives, stale CDN IPs,
        DPI/strategy memory) exactly like a network change - the old
        handler only printed a line, so the first lookups after a long
        sleep paid for dead pooled TLS sessions and a stale DNS answer.

        source="timer" means the power broadcast was never delivered and the
        watcher's wall-clock probe noticed the gap (hybrid/Modern Standby,
        driver quirks): the network-side recovery below runs ALWAYS, while
        the proxy advice only appears when this sleep had restored one.
        """
        _now = time.monotonic()
        # WHICH WAKE IS THIS? The watcher already named the sleep when it
        # found the proxy engaged (its "System wake detected" line). Only
        # the OTHER case - the proxy was already off, so the watcher stayed
        # quiet and just re-read the DNS state - reports the probe, and only
        # once per sleep: that text repeated every ~2 minutes while the
        # machine idled (four such lines in one 14-minute export).
        if source == "timer":
            try:
                self._post_wake_recovery()
            except Exception:      # noqa: BLE001 - recovery is best effort
                pass
            _last = float(getattr(self, "_wake_reported_at", 0.0) or 0.0)
            if (_now - _last) >= self._SLEEP_WAKE_QUIET_S:
                self._wake_reported_at = _now
                try:
                    self.log.info(
                        f"Resume detected by the fallback probe after a "
                        f"{float(gap or 0.0):.0f} s pause (no power "
                        "broadcast).")
                except Exception:      # noqa: BLE001 - logging only
                    pass
        self._sleep_suspend_at = None
        _watch_sight(self)          # the user is here: re-arm the guard
        if not getattr(self, "_sleep_restored", False):
            return
        self._sleep_restored = False
        try:
            self.log.info("Resumed from sleep — HookIP is stopped and the "
                          "internet is direct. Press Start to enable the "
                          "proxy again.")
        except Exception:
            pass
        try:
            # the pooled DoH sessions and caches were established on the
            # pre-sleep network; drop them now, not on the next failure
            _proxy = getattr(self, "proxy", None)
            if _proxy is not None:
                _proxy.reset_adaptive_state()
                self.log.debug("Post-resume: pooled DNS sessions and "
                               "learned per-host state cleared.")
        except Exception:      # noqa: BLE001 - best effort
            pass
        try:
            self._sleep_note = ("Resumed from sleep. HookIP restored your "
                                "normal connection before suspending, so "
                                "the internet is direct — press Start to "
                                "protect it again.")
            notify.notify("HookIP — resumed from sleep",
                          self._sleep_note, timeout_s=12,
                          cooldown_s=30, silent=True)
        except Exception:      # noqa: BLE001 - a toast is a nicety
            pass

    def _handle_session_end(self):
        """Windows is ending the session (logoff / shutdown / restart).
        Run the real close path NOW: WM_ENDSESSION gives roughly five
        seconds before the hard kill, and a proxy left engaged through a
        reboot leaves the machine pointing at a dead 127.0.0.1:<port> —
        no internet until HookIP runs again. The close path restores the
        system proxy first (fastest, most important part), then saves.
        Idempotent: a second broadcast (or a racing X click) is a no-op
        via the _close_done latch.
        """
        if self._close_done:
            return
        try:
            self.log.info("Windows session is ending — restoring the "
                          "system proxy before shutdown…")
        except Exception:
            pass
        self.on_close()

    def _tray_pref(self):
        """The X-button close path runs even when the Settings tab was
        NEVER opened (the widgets — tray_var — are built lazily). Reading
        the missing var raised AttributeError inside the Tk callback: the
        X button did NOTHING and every click logged 'Internal error:
        'App' object has no attribute 'tray_var'' (real 1.2.19 session
        log). Fall back to the saved config value instead."""
        try:
            return bool(self.tray_var.get())
        except (AttributeError, tk.TclError, RuntimeError):
            return bool(getattr(self.cfg, "minimize_to_tray", False))

    def _maybe_ask_diag_consent(self):
        """Show the sharing card ONCE, on the first launch after install.

        Never again once answered: a "no" that keeps being re-asked is a
        dark pattern, and `diag_consent_asked` is persisted for exactly
        that reason (see Config.DEFAULTS).
        """
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        try:
            if _d.state() != "unset":
                return
        except Exception:      # noqa: BLE001
            return
        try:
            from . import diagui
            diagui.ask_consent(self.root, _d._salt, self._diag_answer,
                               _d._context(), _d.install_id())
        except Exception as exc:      # noqa: BLE001 - never block startup
            self.log.debug(f"consent card unavailable: {exc}")
            # UNASKED, NOT ANSWERED: leave the state 'unset' so a later
            # launch can ask, instead of silently recording a refusal.
            return

    def _diag_answer(self, yes: bool):
        """The card's answer. Runs on the UI thread, once."""
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        try:
            if yes:
                _d.grant()
                self.log.ok("Anonymous error reports are ON — thank you. "
                            "You can turn this off in Settings any time.")
            else:
                _d.decline()
                self.log.info("Anonymous error reports stay OFF — nothing "
                              "is sent.")
            self._diag_refresh_row()
        except Exception as exc:      # noqa: BLE001
            self.log.warn(f"could not save the error-report choice: {exc}")

    def _on_diag_autosend(self, _event=None):
        """The auto-send dropdown changed: apply it live, no restart."""
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        # the variable only exists once Settings was built; the handler can
        # fire from a stale binding after a rebuild, so read it defensively
        _var = getattr(self, "_diag_send_var", None)
        label = str(_var.get()) if _var is not None else "Immediately"
        mode = {"Immediately": "now", "Every 15 min": "hourly",
                "Only when I ask": "manual"}.get(label, "now")
        try:
            _d.set_autosend(mode)
            self.log.info(
                {"now": "Error reports are sent as soon as they are "
                       "recorded.",
                 "hourly": "Error reports are batched and sent every "
                           "15 minutes.",
                 "manual": "Error reports wait until you press Send now."
                 }[mode])
        except Exception as exc:      # noqa: BLE001
            self.log.warn(f"could not change the send setting: {exc}")
        self._diag_refresh_row()

    def _flush_diag_queue(self):
        """Send everything waiting now, and SAY what happened.

        The button used to log "Sending N report(s) now…" and then stay
        silent: with the reporting host firewalled the user got no result
        at all, not even "it failed". The send itself stays on the
        background thread (a slow network must not freeze the window), so
        the outcome is reported from a short poll instead of blocking here.
        """
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        # ONE PRESS, ONE REPORT. The button used to log a line and start a
        # fresh 20 s poll on EVERY click, so four presses in a second left
        # four "Sending…" lines interleaved with four watchers, each of
        # which also logged "Still trying to send…" - the storm in the
        # Activity log.
        if getattr(self, "_diag_flush_at", 0.0):
            import time as _t
            if _t.monotonic() - self._diag_flush_at < 4.0:
                return
        import time as _t
        self._diag_flush_at = _t.monotonic()
        s = getattr(_d, "sender", None)
        if s is None:
            self.log.warn("Error reports are off — turn them on first "
                          "(Settings → Privacy → Error reports).")
            self._diag_refresh_row()
            return
        try:
            # REQUEST, NOT JUST FLUSH: flush() wakes the sender, but a
            # sender that already failed is SLEEPING through a doubling
            # retry wait (60 s, 120 s, ...) and the button promised to
            # "try now". request_send() ends that wait first.
            n = (_d.request_send() if hasattr(_d, "request_send")
                 else _d.flush())
        except Exception as exc:      # noqa: BLE001
            self.log.warn(f"could not start the upload: {exc}")
            return
        if not n:
            self.log.info("Nothing is waiting to send.")
            self._diag_refresh_row()
            return
        self.log.info(f"Sending {n} waiting error report(s) now…")
        before_sent = int(getattr(s, "sent", 0))
        before_failed = int(getattr(s, "failed", 0))
        waited = {"n": 0}

        def _report():
            waited["n"] += 1
            sent_now = int(getattr(s, "sent", 0)) - before_sent
            failed_now = int(getattr(s, "failed", 0)) - before_failed
            if sent_now > 0:
                note = getattr(_d, "note_attempt", None)
                if callable(note):
                    note(True)
                self.log.ok(f"Sent {sent_now} error report(s). Thank you.")
                self._diag_refresh_row()
                return
            if failed_now > 0:
                # deferred: the diagnostics UI is optional and must not
                # slow the exe's import path
                from . import diagui as _du
                why = _du.failure_text(_d.status())
                self.log.warn("Could not send: " +
                              (why or "the reporting server did not "
                                      "answer. Reports stay on this PC "
                                      "and are retried automatically."))
                # AN EXPLICIT FAILURE IS ANNOUNCED, not only logged.
                # The announcement used to live inside the periodic
                # status() poll and needed three consecutive failures,
                # so pressing "Send now" with the network gone produced
                # a log line and NOTHING else: the user asked, and the
                # app stayed silent. note_attempt() counts this press
                # and raises the toast when the cause is not a blip.
                note = getattr(_d, "note_attempt", None)
                if callable(note):
                    note(False, str(getattr(s, "last_error", "") or ""))
                self._diag_refresh_row()
                return
            if waited["n"] < 40:          # ~20 s
                try:
                    self.root.after(500, _report)
                except (tk.TclError, RuntimeError):
                    pass
                return
            # still nothing after 20 s: say so rather than leave the user
            # wondering whether the button worked at all
            self.log.warn("Still trying to send — the reporting server has "
                          "not answered. Reports stay on this PC and are "
                          "retried automatically.")
            self._diag_refresh_row()

        try:
            self.root.after(500, _report)
        except (tk.TclError, RuntimeError):
            pass
        self._diag_refresh_row()

    def _diag_refresh_row(self):
        """Re-render the Privacy row after any state change. Safe when the
        Settings tab was never built (the widgets are cached handles)."""
        _d = getattr(self, "diag", None)
        btn = getattr(self, "_diag_btn", None)
        try:
            from . import diagui
            state = _d.state() if _d is not None else "unset"
        except Exception:      # noqa: BLE001
            return
        text = ""
        try:
            if btn is not None and btn.winfo_exists():
                btn.configure(text="On — turn off" if state == "granted"
                              else "Off — turn on")
        except (tk.TclError, AttributeError):
            pass
        lbl = getattr(self, "_diag_status", None)
        try:
            if lbl is not None and lbl.winfo_exists():
                text = diagui.status_text(_d)
                lbl.configure(text=text)
                self._diag_status_fit(lbl)
        except (tk.TclError, AttributeError):
            pass
        clr = getattr(self, "_diag_clear", None)
        try:
            if clr is not None and clr.winfo_exists():
                clr.configure(state="normal" if (text and "0 waiting" not in text
                                                 and "everything has been sent"
                                                 not in text) else "disabled")
        except (tk.TclError, AttributeError):
            pass

    def _diag_status_fit(self, lbl):
        """Wrap the status text at the width the row actually has.

        A fixed wraplength is wrong at both ends: too wide and the text
        still leaves the window at the 720 px minimum, too narrow and a
        maximised window shows a column of eight words. The row's real
        width is only known after layout, so measure the PARENT once the
        geometry has settled - two idle passes, because the first can run
        before the frame has been given its final width.
        """
        def _apply(_n=0):
            try:
                if not lbl.winfo_exists():
                    return
                w = int(lbl.master.winfo_width())
                if w > 40:
                    # minus the horizontal padding the label is packed with
                    lbl.configure(wraplength=max(160, w - 16))
                    return
            except (tk.TclError, AttributeError):
                return
            if _n < 2:                     # not laid out yet: try again
                try:
                    self.root.after_idle(lambda: _apply(_n + 1))
                except (tk.TclError, RuntimeError):
                    pass

        try:
            self.root.after_idle(_apply)
        except (tk.TclError, RuntimeError):
            pass

    def _toggle_diag_consent(self):
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        if _d.state() == "granted":
            _d.decline()
            self.log.info("Anonymous error reports turned OFF.")
        else:
            _d.grant()
            self.log.ok("Anonymous error reports turned ON.")
        self._diag_refresh_row()

    def _show_diag_preview(self):
        """The exact scrubbed payload - the same code that runs on upload."""
        _d = getattr(self, "diag", None)
        rows = _d.preview() if _d is not None else []
        try:
            from . import diagui
            # PASS THE REAL VALUES. This call used to hand show_preview only
            # a salt, so the example it built carried a fake all-zeros
            # install_id and no context - a preview that did not match the
            # bytes actually uploaded, in the one window whose whole job is
            # to show them.
            diagui.show_preview(
                self.root, rows,
                getattr(_d, "_salt", "") if _d else "",
                _d._context() if _d is not None else "",
                _d.install_id() if _d is not None else "")
        except Exception as exc:      # noqa: BLE001
            self.log.warn(f"could not show the report preview: {exc}")

    def _clear_diag_queue(self):
        _d = getattr(self, "diag", None)
        if _d is None:
            return
        n = _d.clear()
        self.log.info(f"Deleted {n} waiting error report(s) from this PC.")
        self._diag_refresh_row()

    def _on_close_request(self):
        """X button: hide to tray when tray mode is on — the proxy keeps
        running and the tray icon is the way back. Real exit lives in the
        tray menu (or on the X when tray is disabled)."""
        try:
            if self.tray.available and self._tray_pref():
                # HIDDEN-BUT-RUNNING IS THE RISKIEST STATE: the window is
                # gone from the taskbar, so "End task" and a hard shutdown
                # are the only ways out of it - make sure the restore belt
                # is real BEFORE the app disappears.
                belt = False
                try:
                    belt = bool(winproxy.ensure_restore_safety())
                except Exception:      # noqa: BLE001
                    belt = False
                self.root.withdraw()
                self.log.info("Hidden to tray — right-click the tray icon "
                              "to restore, start/stop the proxy, or exit.")
                # TASK MANAGER'S 'END TASK' SENDS WM_CLOSE, WHICH IS THIS
                # EXACT PATH. To a user who just ended the task that reads
                # as "HookIP is gone", while the process keeps running and
                # Windows keeps routing everything through it — and if the
                # next kill happens before the crash belt is armed, the
                # internet stays broken until the next sign-in. So hiding
                # is never silent: the tray balloon says where the app
                # went, and a belt that could not be confirmed is a LOUD
                # warning instead of a swallowed exception.
                try:
                    if not belt:
                        self.log.warn(
                            "Crash recovery could not be confirmed before "
                            "hiding to the tray — if Windows ends HookIP "
                            "now, use the tray menu's Exit (or press "
                            "Restore internet) so the proxy is released.")
                    _tb = getattr(self, "tray", None)
                    _balloon = getattr(_tb, "balloon", None)
                    if callable(_balloon):
                        _balloon(
                            "HookIP is still running",
                            "The window is hidden in the tray and the proxy "
                            "is still active. Right-click the tray icon and "
                            "choose Exit to close HookIP and restore your "
                            "normal internet settings.")
                    elif self.running:
                        # no tray balloon (this build's tray has none): use
                        # the same toast every other user-facing event
                        # uses, so the hide is never silent.
                        notify.notify(
                            "HookIP is still running",
                            "The window is hidden in the tray and the proxy "
                            "is still active. Right-click the tray icon and "
                            "choose Exit to close HookIP and restore your "
                            "normal internet settings.",
                            timeout_s=12, expiration_min=10)
                except Exception:      # noqa: BLE001 - never block the hide
                    pass
                return
        except (tk.TclError, RuntimeError):
            pass
        self.on_close()

    def on_close(self):
        # single-shot latch: tray Exit, a session-end broadcast and the X
        # button can race — a second run would destroy an already
        # destroyed window and session_end/close the log twice
        if getattr(self, "_close_done", False):
            return
        self._close_done = True
        # STOP THE DIAGNOSTIC SENDER BEFORE THE LOG: it holds a daemon
        # thread, and stopping it first means no record is enqueued while
        # the session log is being closed underneath it.
        try:
            _diag = getattr(self, "diag", None)
            if _diag is not None:
                _diag.stop()
        except Exception:      # noqa: BLE001 - shutdown never raises
            pass
        # STARTUP TIMERS: a 60/120 ms callback still pending when the
        # window goes away is reported by Tk as "invalid command name
        # ..._reflow_header_when_mapped" - cosmetic, but it lands in the
        # log of every fast close and reads like a real fault.
        for _aid in getattr(self, "_after_ids", None) or []:
            try:
                self.root.after_cancel(_aid)
            except (tk.TclError, ValueError, RuntimeError):
                pass
        self._after_ids = []
        _cancel_loading = getattr(self, "_loading_cancel", None)
        if _cancel_loading is not None:
            try:
                _cancel_loading()
            except Exception:      # noqa: BLE001 - closing must never raise
                pass
        try:
            self._closing.set()
            # the session-end watcher must not deliver a second broadcast
            # while we are mid-close (its event is latched inside the
            # watcher too, but stop() also frees the hidden window)
            if self._end_watch:
                try:
                    self._end_watch.stop()
                except Exception:
                    pass
            if self.running:
                self.stop_proxy(tell_user=False)   # no toast during exit
            # the final save must never skip the cleanup below (tray icon,
            # log file) — a failed save used to leave the tray icon behind
            try:
                # window size/position travels with the settings: the next
                # launch reopens the SAME shape instead of the default
                # (remember=off forgets it, like everything else)
                self.cfg.win_geometry = _pruned_geometry(
                    MAXED_GEOMETRY if self._is_maximized()
                    else self.root.winfo_geometry())
                self.cfg.minimize_to_tray = self._tray_pref()
                if self.cfg.remember:
                    self._cfg_save("exit")
            except Exception:
                pass
            # strategy memory is persisted by the APP after the system
            # proxy is restored (stop() no longer saves); keep a local
            # reference — self.proxy is cleared by stop_proxy
            _proxy = self.proxy
            try:
                if _proxy:
                    _proxy.persist_strat_memory()
            except Exception:
                pass
            # THE ACTIVATION OBJECTS GO FIRST: a window that closes while
            # the single-instance mutex / activation event are still open
            # looks like a LIVE but unresponsive instance, and the next
            # launch then reports "already running" for an app that is
            # gone. Closing them makes the next launch start normally.
            try:
                _nrel = winproxy.release_instance_handles()
                self.log.debug(f"Closed {_nrel} instance handle(s).")
            except Exception:      # noqa: BLE001
                pass
            self.log.session_end()
            self.log.close_file()
            try:
                self.tray.stop()
            except Exception:
                pass
            # ORPHAN TOASTS: a toast still starting at exit keeps a hidden
            # powershell.exe alive for seconds; wait for the live ones
            # (bounded) so the process tree really ends with HookIP.
            try:
                notify.reap_live(timeout_s=3.0)
            except Exception:
                pass
        finally:
            self.root.destroy()


def _capture_tk_wheel_bindings():
    """Remember Tk's own Text wheel bindings, then take the wheel over.

    A widget-level binding cannot stop a CLASS binding, so Tk's Text
    would scroll THREE LINES per notch (two axis steps: class + ours)
    and page the pane with Shift <MouseWheel>. The reference copies are
    kept in App.SCROLL_CLASS_BINDINGS for the regression tests (the
    "no page without Shift" rule) and then cleared: this one handler
    owns both axes on every pane.

    A bare Tcl interpreter is enough to READ and CLEAR class bindings -
    no window, no display, safe under Tk() errors in a headless test."""
    interp = tk.Tcl()
    for cls in App.SCROLL_PAGE_CLASS:
        try:
            bound = str(interp.eval(f"bind {cls} <MouseWheel>") or "")
        except tk.TclError:
            bound = ""
        App.SCROLL_CLASS_BINDINGS[cls] = bound
        if bound:
            try:
                interp.eval(f"bind {cls} <MouseWheel> {{}}")
            except tk.TclError:
                pass




def _upstream_self_loop(field, own_port):
    """Error message when a typed upstream points at HOOKIP itself, or
    None when it is usable. A user pasting '127.0.0.1:<this port>' (or
    any loopback spelling of it) makes every connection chain into our
    own listener — an infinite proxy recursion that burns CPU and
    sockets with zero traffic flowing. Loopback at OTHER ports (a local
    Clash/V2Ray) is legitimate. Pure so the guard is testable.
    """
    field = str(field or "").strip()
    if not field:
        return None
    # '::ffff:127.0.0.1:8890' is the IPv6-mapped loopback WITH port — but
    # _upstream_target treats an unbracketed multi-colon host as a bare
    # IPv6 (default port), so the mapped spelling must be pre-stripped
    # here or the guard lets the self-loop through
    probe = field
    if probe.lower().startswith("::ffff:") and probe.count(":") > 2:
        probe = probe[len("::ffff:"):]
    try:
        from .proxy import _upstream_target   # deferred (exe load speed)
        uh, up_ = _upstream_target(probe)
    except Exception:
        uh, up_ = probe, 0
    uh_l = uh.lower().rstrip(".")   # 'localhost.' is the same host
    loop = uh_l in ("localhost",)
    try:
        import ipaddress
        _ip = ipaddress.ip_address(uh_l)
        loop = (_ip.is_loopback or _ip.is_unspecified)
        # IPv4-mapped IPv6 (::ffff:127.0.0.1) is loopback through its v4
        _mapped = getattr(_ip, "ipv4_mapped", None)
        if _mapped is not None:
            loop = loop or _mapped.is_loopback or _mapped.is_unspecified
    except ValueError:
        pass
    if up_ == int(own_port) and loop:
        return (f"Upstream proxy {field} points at HookIP itself (this "
                f"proxy listens on 127.0.0.1:{own_port}) — that would "
                "chain every connection into an infinite loop. Point it "
                "at the OTHER proxy (e.g. a local Clash on its own port) "
                "or leave it empty.")
    return None


def _uninstall_waiter_lines(targets, dir_target, pid):
    """PowerShell for the detached uninstall waiter (pure function —
    unit-testable): wait for the HookIP process to fully exit, then
    delete the program file(s) and, when one was given, the whole data
    folder. -LiteralPath everywhere: paths with apostrophes (O'Neil)
    must not break the command the way the old unquoted waiter did."""
    q = lambda s: str(s).replace("'", "''")
    return ("Wait-Process -Id %d -ErrorAction SilentlyContinue; " % pid
            + "Start-Sleep -Milliseconds 800; "
            + "".join("Remove-Item -LiteralPath '%s' -Recurse -Force "
                      "-ErrorAction SilentlyContinue; " % q(t)
                      for t in targets if t)
            + ("Remove-Item -LiteralPath '%s' -Recurse -Force "
               "-ErrorAction SilentlyContinue" % q(dir_target)
               if dir_target else ""))


def _crash_log_dir_hint():
    """Where the newest session log lives — portable-mode aware (under
    HookIP.portable the data folder is the exe's own directory, not
    %LOCALAPPDATA%, which the old hardcoded hint got wrong)."""
    return os.path.join(_APP_DIR, "logs")


def _consume_update_rollback_note(exe_dir):
    """Report + clear the update-waiter's rollback note. The self-healing
    update waiter writes <exe>.rollback when the downloaded update could
    not be STARTED at all (the wild case: antivirus deleted the freshly
    extracted python315.dll, the PyInstaller bootloader showed 'Failed
    to load Python DLL') and restored the previous version. The next
    successful launch tells the user what happened — silently deleting
    the note would turn an AV fight into a mysterious 'downgrade'.
    Returns the note text (None when there was none)."""
    try:
        note = os.path.join(exe_dir, "HookIP.exe.rollback")
        if not os.path.isfile(note):
            return None
        with open(note, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
        os.remove(note)
        return text or "update failed to start"
    except OSError:
        return None


def _sweep_stale_mei_dirs():
    winproxy.set_thread_description("hookip-mei-sweep")
    """Delete PyInstaller onefile extraction dirs (_MEI*) older than one
    day. A KILLED HookIP (Task Manager, AV heuristic, power loss) skips
    the bootloader's own cleanup — 5 testers killed instances often and
    left 142 dirs / 3.9 GB of small files in %TEMP%. The garbage slows
    every launch twice: the AV indexes the fresh extraction alongside it,
    and disk space on small SSDs. Safe: the CURRENT process's own dir is
    never touched (sys._MEIPASS); a dir is removed only when its mtime is
    > 24 h old AND no live process holds it (locked files raise — skipped).
    Returns (removed, bytes_freed) for the log line. Never raises."""
    try:
        import shutil
        mine = getattr(sys, "_MEIPASS", None)
        temp = os.environ.get("TEMP") or os.environ.get("TMP")
        if not temp:
            return 0, 0
        now = time.time()
        removed, freed = 0, 0
        for d in os.scandir(temp):
            if not d.name.startswith("_MEI") or not d.is_dir():
                continue
            if mine and os.path.abspath(d.path) == os.path.abspath(mine):
                continue
            try:
                age = now - d.stat().st_mtime
                if age < 86400:       # a day: never race a live extractor
                    continue
                size = 0
                for root, _dirs, files in os.walk(d.path):
                    for f in files:
                        try:
                            size += os.path.getsize(os.path.join(root, f))
                        except OSError:
                            pass
                shutil.rmtree(d.path, ignore_errors=True)
                if not os.path.exists(d.path):
                    removed += 1
                    freed += size
            except OSError:
                continue              # in use / permission — next run
        return removed, freed
    except Exception:
        return 0, 0


def _win_ram_percent():
    """Own working set as a % of physical RAM (None when unavailable).

    Structure classes, WinDLL handles and the GetProcessMemoryInfo
    prototype are created ONCE here: building them per sample (class
    creation + DLL lookup on the UI thread) was pointless churn. The
    DECLARED PROTOTYPES are mandatory - without them ctypes passes a
    32-bit cb / int handle, the call fails with ERROR_BAD_LENGTH and
    the sample silently reads None.
    """
    global _RES_APIS
    if _RES_APIS is None:
        try:
            import ctypes
            from ctypes import wintypes as _wt

            class PMC(ctypes.Structure):
                _fields_ = [("cb", _wt.DWORD), ("PageFaultCount", _wt.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]

            class MSE(ctypes.Structure):
                _fields_ = [("dwLength", _wt.DWORD),
                            ("dwMemoryLoad", _wt.DWORD),
                            ("ullTotalPhys", ctypes.c_uint64),
                            ("ullAvailPhys", ctypes.c_uint64),
                            ("ullTotalPageFile", ctypes.c_uint64),
                            ("ullAvailPageFile", ctypes.c_uint64),
                            ("ullTotalVirtual", ctypes.c_uint64),
                            ("ullAvailVirtual", ctypes.c_uint64),
                            ("ullAvailExtendedVirtual", ctypes.c_uint64)]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GlobalMemoryStatusEx.restype = ctypes.c_int
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MSE)]
            gpm = None
            try:
                psapi = ctypes.WinDLL("psapi", use_last_error=True)
                psapi.GetProcessMemoryInfo.restype = ctypes.c_int
                psapi.GetProcessMemoryInfo.argtypes = [
                    _wt.HANDLE, ctypes.POINTER(PMC), _wt.DWORD]
                gpm = psapi.GetProcessMemoryInfo
            except (AttributeError, OSError):
                gpm = None
            _RES_APIS = (ctypes, PMC, MSE, k32, gpm)
        except Exception:       # noqa: BLE001 - sampling is best-effort
            _RES_APIS = False
    if not _RES_APIS:
        return None
    try:
        ctypes, PMC, MSE, k32, gpm = _RES_APIS
        if gpm is None:
            return None
        ms = MSE(); ms.dwLength = ctypes.sizeof(MSE)
        if not (k32.GlobalMemoryStatusEx(ctypes.byref(ms))
                and ms.ullTotalPhys):
            return None
        pmc = PMC(); pmc.cb = ctypes.sizeof(PMC)
        if not gpm(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return None
        return 100.0 * pmc.WorkingSetSize / ms.ullTotalPhys
    except Exception:           # noqa: BLE001
        return None


_RES_APIS = None


def _watch_sight(app):
    """Tell the suspend watcher the user is at the machine right now.

    Start, Stop and resume are the only moments HookIP can PROVE a user is
    present; the watcher's idle guard is only meaningful for such a
    session (its short-awake window must never keep an unattended sign-in
    screen alive). Never raises: the guard is a safety net, not a
    dependency."""
    watch = getattr(app, "_end_watch", None)
    fn = getattr(watch, "sight", None)
    if fn is None:
        return
    try:
        fn()
    except Exception:          # noqa: BLE001 - guard only
        pass


def _note_loading(obj, detail):
    """Record + repaint the Start overlay's stage detail when it exists.

    Module-level for the same reason as _settle_loading: decoration must
    never break a duck-typed App stand-in."""
    fn = getattr(obj, "_loading_note", None)
    if fn is None:
        return
    try:
        fn(detail)
    except Exception:      # noqa: BLE001 - decoration only
        pass


    # REMOVED: the module-level _settle_loading() wrapper. It looked up
    # App._loading_settle, which no call site ever used: every stage goes
    # through _note_loading -> App._loading_note, which records the detail
    # AND repaints. A second "settle" entry point with no caller is how the
    # overlay ended up with a detail line nothing wrote.


def _tell_already_running():
    """The live instance did not answer: say so, instead of exiting mute.

    A tray-hidden HookIP is invisible, so "I opened it again and nothing
    happened" is the worst possible outcome - this points at where the
    app is and how to reach it."""
    try:
        root = tk.Tk()
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except tk.TclError:
            pass
        messagebox.showinfo(
            APP_NAME,
            f"{APP_NAME} is already running, but it did not respond "
            "to this launch.\n\n"
            "It may be busy, minimised to the notification area, or stuck "
            "behind another window.")
        root.destroy()
    except Exception:      # noqa: BLE001 - a dialog is best effort
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                f"{APP_NAME} is already running, but it did not respond "
                "to this launch. Look for it in the notification area.",
                APP_NAME, 0x40)
        except Exception:      # noqa: BLE001
            pass


def run():
    # ANTI-DEBUG STARTUP GATE: a kernel-visible debugger can read the
    # DPAPI key material out of memory, so HookIP refuses to start under
    # one. HOOKIP_ALLOW_DEBUG=1 is the explicit developer escape hatch;
    # the process-name scan stays advisory and never blocks a clean run.
    antidebug.hide_current_thread()
    if not antidebug.debug_env_allowed() and antidebug.definitive_debugger():
        try:
            import ctypes as _ct2
            _ct2.windll.user32.MessageBoxW(
                None,
                "HookIP detected a debugger attached to this process.\n\n"
                "It will not start, because at-rest key material would be "
                "readable in memory.\n\n"
                "For a deliberate debugging session set "
                "HOOKIP_ALLOW_DEBUG=1 before launching.",
                "HookIP — debugger detected", 0x10)
        except Exception:      # noqa: BLE001 - gate must not crash silently
            pass
        return
    # stable taskbar identity: without an explicit AppUserModelID
    # Windows groups a renamed/updated exe by its OLD path image,
    # which is how a self-updated build kept the python icon until
    # the shell cache expired
    try:
        import ctypes as _ct
        _ct.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "HookIP.desktop")
    except Exception: # noqa: BLE001 — cosmetic only
        pass
    # STALE-EXTRACTION SWEEP: killed instances leave their PyInstaller
    # _MEI dirs in %TEMP% forever (the bootloader only cleans up on a
    # clean exit) — 142 dirs / 3.9 GB measured on one tester machine.
    # The garbage slows every launch (AV indexes the fresh extraction
    # alongside it). Runs BEFORE the window exists but AFTER the import
    # (the import IS the extraction — sweeping first would race it); on
    # a slow disk this is up to ~0.5 s, so it moves to a worker and
    # never delays the window.
    threading.Thread(target=_sweep_stale_mei_dirs, daemon=True).start()
    # update leftover cleanup: the waiter keeps the previous
    # build as HookIP.exe.old-<pid>; the old fixed-name-only
    # sweep left one file behind on EVERY update, forever
    if getattr(sys, "frozen", False):
        try:
            base_exe = os.path.join(
                os.path.dirname(os.path.abspath(sys.executable)),
                "HookIP.exe")
            for old in [base_exe + ".old"] + \
                    sorted(glob.glob(base_exe + ".old-*")):
                try:
                    if os.path.isfile(old):
                        os.remove(old)
                except OSError:
                    pass  # locked/AV-scanning — next run
        except OSError:
            pass
        _rb = _consume_update_rollback_note(
            os.path.dirname(os.path.abspath(sys.executable)))
        if _rb:
            try:
                notify.notify(
                    "HookIP — update rolled back",
                    "The downloaded update could not start (antivirus "
                    "interference is the usual cause) — the previous "
                    "version is running. Try 'Check for updates' again, "
                    "or allow HookIP in your antivirus.",
                    timeout_s=30, expiration_min=30)
            except Exception:       # noqa: BLE001 — a nicety, never fatal
                pass
    # Single instance: if another HookIP is running, activate it and exit.
    # None = another instance holds the mutex; False = the mutex could not
    # be created at all (a NULL handle used to be reported as 'already
    # running', which was a lie) — proceed without single-instance then.
    # RESILIENT single-instance: a tool that pre-creates the well-known
    # primary mutex used to block HookIP from starting FOREVER ('already
    # running' with nothing running). The resilient check verifies the
    # paired activation event before trusting the mutex, and falls back
    # to an alternate name pair when the holder is dead or faked.
    mutex, _activate_event = winproxy.acquire_single_instance_resilient()
    if mutex:
        # released by a deliberate close (see winproxy.release_instance_handles)
        winproxy.remember_instance_handles(mutex)
    if mutex is False:
        mutex = None
    elif mutex is None:
        # RELAUNCH IS A 'SHOW ME': clicking the same exe while HookIP is
        # already live means 'bring the window up', not 'you already have
        # one'. The live instance ACKNOWLEDGES the request; the old silent
        # SetEvent exited without a word even when nobody was listening, so
        # a running-but-unresponsive copy looked like "nothing happens".
        if not winproxy.request_activation():
            _tell_already_running()
        return
    # DPI BEFORE THE FIRST WINDOW: the splash is created here, before the
    # constructor's own call - a 150%-scaled display would otherwise
    # bitmap-stretch it and the art would look blurred
    _set_dpi_awareness()
    root = tk.Tk()
    # THE LAUNCH SPLASH: everything below (config decrypt, session log,
    # native self-check, the widget tree) happens before the main window
    # can paint, so the ASCII art is shown first - in its own tiny
    # topmost window, because the main window must not appear empty.
    splash = None
    try:
        from .splash import Splash
        root.withdraw()          # no blank window flashing under the art
        splash = Splash(root, bg=BG, fg=FG, accent=ACCENT, muted=MUTED,
                        version="v" + __version__, ok=OK, teal=TEAL)
    except Exception:            # noqa: BLE001 - never block startup
        splash = None
        root.deiconify()
    app = None
    try:
        app = App(root, splash=splash)
        if splash is not None:
            # holds the art for a readable minimum FROM ITS FIRST PAINT and
            # records how long start-up actually hid behind it
            try:
                _delay, _visible = splash.finish()
                app.log.debug(
                    "Launch splash: painted %.2f s after start, kept on "
                    "screen %.2f s (start-up finished before it closed)."
                    % (_delay, _visible))
            except Exception:      # noqa: BLE001 - decoration only
                splash.close()
            splash = None
        root.deiconify()
        # the entrance fade plays on the REAL window now: the constructor's
        # call ran while the window was withdrawn and returned early
        app._fade_in()
        root.mainloop()
    except Exception:
        if splash is not None:
            splash.close()
            root.deiconify()
        # GUARD: a startup crash used to die silently (window blinks and
        # vanishes). Show what happened, and restore any proxy we changed.
        import traceback
        err = "".join(traceback.format_exception_only(
            sys.exc_info()[0], sys.exc_info()[1])).strip()
        try:
            from .logutil import Log
            l = Log()
            l.error(f"Startup failure: {err}")
            l.session_end()
            l.close_file()
        except Exception:
            pass
        try:
            if winproxy.has_backup():
                winproxy.restore_from_file()
            elif winproxy.looks_like_ours(winproxy.read_current()):
                # no app instance exists here (no session port/token), so
                # the one-arg _is_ours heuristic used to fall through to
                # startswith('127.0.0.1') — which wiped a local Clash or
                # Fiddler proxy on a startup crash. The self-identifying
                # PAC URL ('/hookip-…pac') is the only safe marker.
                winproxy.remove_proxy()
        except Exception:
            pass
        try:
            messagebox.showerror(
                APP_NAME,
                "HookIP failed to start:" + chr(10) * 2 + err[:600] +
                "Your internet settings were left untouched." + chr(10) +
                "Details are in the newest log file under " +
                _crash_log_dir_hint())
        except Exception:
            pass
    try:
        import ctypes
        ctypes.windll.kernel32.CloseHandle(mutex)
    except Exception:
        pass
