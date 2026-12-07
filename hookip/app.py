"""HookIP desktop app (tkinter, dark theme)."""
import glob
import os
import queue
import re
import secrets
import sys
import socket
import subprocess
import threading
import time
import platform
import struct
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from . import __version__, __build_id__, APP_NAME
from . import dnsmsg
from . import logutil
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
from . import native as _nativeparser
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
SELECT_BG = "#2d3b5c" # text selection on dark panes
SELECT_FG = "#ffffff"
# button fills carry WHITE text: the raw OK/ERR text colors only reach
# 2.5:1 and 3.4:1 under white (unreadable Start/Stop labels on glossy
# laptop panels). These tones keep white >= 4.5:1 in both states.
BTN_OK = "#238636"
BTN_OK_HI = "#2b7a3b"
BTN_ERR = "#b62324"
BTN_ERR_HI = "#d13438"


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
                     virt_x=0, virt_y=0, virt_w=0, virt_h=0):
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
    try:
        virt_x, virt_y = int(virt_x), int(virt_y)
        virt_w, virt_h = int(virt_w), int(virt_h)
    except (TypeError, ValueError, OverflowError):
        virt_x, virt_y, virt_w, virt_h = 0, 0, 0, 0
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
    return {"work_w": work_w, "work_h": work_h, "scale": scale,
            "scale_standard": standard, "standard_scale": standard,
            "portable": bool(portable), "compact": compact,
            "min_w": min_w, "min_h": min_h,
            "default_w": default_w, "default_h": default_h,
            "max_w": max(320, work_w - 20),
            "max_h": max(360, work_h - 40),
            "virt_x": virt_x, "virt_y": virt_y,
            "virt_w": virt_w, "virt_h": virt_h}


def _fit_window(plan, saved):
    """Clamp a saved window geometry to this machine's work area.
    A geometry saved on a 100% desktop must not reopen taller than a
    150% laptop's screen; garbage/off-screen values fall back.
    """
    default = f"{plan['default_w']}x{plan['default_h']}"
    if not saved:
        return default
    import re as _re
    m = _re.match(r"^(\d+)x(\d+)([+-]\d+[+-]\d+)?$", str(saved))
    if not m:
        return default
    w = max(plan["min_w"], min(int(m.group(1)), plan["max_w"]))
    h = max(plan["min_h"], min(int(m.group(2)), plan["max_h"]))
    geo = f"{w}x{h}"
    pos = m.group(3)
    if not pos:
        return geo
    # CAPTURE the sign: the old regex captured only the digits, so a
    # window saved on a monitor LEFT of primary (-1920+0) was validated as
    # x=+1920 and treated as off-screen garbage — it reopened on the
    # primary monitor instead of where the user left it.
    pm = _re.match(r"^([+-]\d+)([+-]\d+)$", pos)
    if not pm:
        return geo
    x, y = int(pm.group(1)), int(pm.group(2))
    # VIRTUAL-SCREEN BOUNDS: a multi-monitor desktop can legitimately place
    # the window at negative x/y. The primary work area is only the size
    # clamp; placement is valid anywhere in the virtual desktop as long as
    # a reachable strip stays visible.
    vx = int(plan.get("virt_x", 0))
    vy = int(plan.get("virt_y", 0))
    vw = int(plan.get("virt_w", plan["work_w"]))
    vh = int(plan.get("virt_h", plan["work_h"]))
    if (x > vx + vw - 120 or y > vy + vh - 60
            or x + 120 < vx or y + 60 < vy):
        return default
    return geo + pos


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
            work_w = int(rect.right - rect.left)
            work_h = int(rect.bottom - rect.top)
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
                            virt_x, virt_y, virt_w, virt_h)


class App:
    # lazy-tab holder frames (created in _build, typed for pyright: the
    # builders run later than the assignment pyright can see)
    _logf_holder: ttk.Frame
    _setf_holder: ttk.Frame
    _diagf_holder: ttk.Frame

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
    _dash_dirty: bool = False
    _log_dirty: bool = False

    def __init__(self, root: tk.Tk):
        self.root = root
        # diag pump machinery BEFORE anything schedules a pump tick: the
        # pump starts at 200 ms, the Diagnostics tab builds lazily — on
        # a fresh launch every tick used to raise AttributeError
        # ('no attribute _diag_lock', 5×/s in the log)
        self._diag_queue = []
        self._diag_lock = threading.Lock()
        saved = Config.load()
        # "Remember settings" unchecked → start from defaults (settings were forgotten)
        self.cfg = saved if saved.remember else Config()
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
        # start the guard AFTER _log_file exists: the retention purge uses
        # it as the never-delete name — a race here would make keep="" for
        # a moment (harmless today: a fresh session log always has a fresh
        # mtime, but the dependency should not be implicit)
        try:
            import threading as _th
            _th.Thread(target=self._startup_dataguard, daemon=True).start()
        except Exception:
            pass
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
                # even when the user never opens Diagnostics.
                try:
                    from . import diagbundle as _db
                    _db.auto_collect(self.log, self.cfg, os.path.join(
                        os.path.dirname(self._log_dir), "reports"))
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
            qpath = getattr(self.cfg, "quarantine_path", None) or                 (SETTINGS_PATH + ".bad")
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
            self._gap_watch_at = time.monotonic()
            root.after(2500, self._sleep_gap_watch)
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
        self._fade_in()
        self._lock_window_style()
        self._recover_stale_proxy()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close_request)
        # thread-safe UI event queue: background threads NEVER call tk
        self._ui_queue = queue.Queue()
        self._closing = threading.Event()
        self.root.after(150, self._pump_ui)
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
            self.root.after(250, self._ui_heartbeat)
        except (RuntimeError, tk.TclError):
            pass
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
        # the pump is scheduled UNCONDITIONALLY: a first add failure used
        # to leave available=False with no pump running — the TaskbarCreated
        # recovery then re-added the icon whose clicks queued events nobody
        # drained (a working icon that did nothing)
        self.root.after(250, self._pump_tray)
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
                lambda: self._ui_queue.put(("resume", ())))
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
                self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
            if cleared:
                self.log.ok("Cleared stale CLI-tool environment entries from "
                            "a previous session (" + detail + ").")
        except Exception:      # noqa: BLE001 — heal must never kill startup
            pass
        # the log pump starts with the LOG TAB (400 ms): the pump needs
        # self.log_text to exist (it renders into it); before that the
        # entries buffer in Log._buf and render on the first tick after
        self._schedule_log_pump(400)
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

            def watcher():
                winproxy.set_thread_description("hookip-activate-watch")
                # the EVENT HANDLE must be closed when the loop ends: a
                # leaked handle kept the named object alive after a clean
                # exit, so a launch in that window saw 'event open' and
                # misread the just-exited app as 'already running'
                try:
                    while not self._closing.is_set():
                        if winproxy._k32.WaitForSingleObject(ev, 1000) == 0:
                            try:
                                self._ui_queue.put(("show", ()))
                            except Exception:
                                return
                        time.sleep(0.05)
                        if self._closing.is_set():
                            return
                finally:
                    try:
                        winproxy._k32.CloseHandle(ev)
                    except Exception:
                        pass

            threading.Thread(target=watcher, daemon=True).start()
        except Exception:
            pass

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
        try:
            self.root.after(150, self._pump_ui)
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
            self._handle_resume()
        elif kind == "update":
            self._update_result(*args)
        elif kind == "diag_done":
            for b in self._diag_buttons:
                _set_state(b, "normal")
        elif kind == "emergency_done":
            self._set_running_ui(False)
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
        try:
            self.root.after(250, self._pump_tray)
        except (tk.TclError, RuntimeError):
            return


    # -- update check ----------------------------------------------------
    UPDATE_REPO = "justcamop555-pixel/HookIP"
    # checksum fetched at CHECK time (see _update_worker.tag_checksum);
    # None until a check completes
    _update_sha_pre = None
    # NO third-party mirrors: the update bytes and the checksum both come
    # from GitHub only — a mirror serving a swapped exe would defeat the
    # whole fail-closed design. Unreachable CDN ⇒ download fails visibly,
    # it does not fall back to untrusted infrastructure.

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
            ok_p = 1 <= int(self.port_var.get()) <= 65535
        except (ValueError, tk.TclError, AttributeError):
            ok_p = False
        try:
            ok_f = 1 <= int(self.frag_var.get()) <= 255
        except (ValueError, tk.TclError, AttributeError):
            ok_f = False
        try:
            ok_r = 0 <= int(self.retention_var.get()) <= 3650
        except (ValueError, tk.TclError, AttributeError):
            ok_r = getattr(self, "retention_var", None) is None
        try:
            self.port_e.configure(foreground=FG if ok_p else ERR)
            self.frag_e.configure(foreground=FG if ok_f else ERR)
            self.port_hint.configure(text="" if ok_p else "1–65535")
            self.frag_hint.configure(text="" if ok_f else "1–255")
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
            if ok_p:
                p_num = int(self.port_var.get())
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
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                        s.bind(("127.0.0.1", p_num))
                        if self.running:
                            avail_txt, avail_fg = ("free — press ⏹ Stop, then "
                                                   "▶ Start to switch"), WARN
                        elif p_num <= 1023:
                            avail_txt, avail_fg = "well-known port — may clash", WARN
                        else:
                            avail_txt, avail_fg = "free", OK
                    except OSError as exc:
                        if getattr(exc, "winerror", None) == 10013:
                            avail_txt, avail_fg = ("blocked by Windows "
                                                   "(reserved range) — pick "
                                                   "another"), ERR
                        else:
                            avail_txt, avail_fg = "in use — Start may fail", ERR
                    finally:
                        try:
                            s.close()
                        except OSError:
                            pass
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

    def _find_free_port(self):
        """Pick a random verified-free port near the default range and fill
        the entry (same exclusive bind Start uses)."""
        if self.running:
            self.log.info("The proxy is running on its own port — stop it "
                          "before changing the setting.")
            return
        try:
            self._ensure_settings_built()
        except Exception:   # noqa: BLE001 — a failed build just logs below
            pass
        if getattr(self, "port_var", None) is None:
            self.log.error("Settings are not available — cannot fill a port.")
            return
        import random
        for _ in range(60):
            p = random.randint(9000, 9899)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                s.bind(("127.0.0.1", p))
            except OSError:
                continue
            finally:
                try:
                    s.close()
                except OSError:
                    pass
            self.port_var.set(str(p))
            self.log.info(f"Port {p} is free — filled into Settings "
                          "(applies on next Start).")
            return
        self.log.error("No free port found in 9000–9899 — type one manually.")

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
        for p in pats:
            if self._unusable_in_pac(p):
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
                self.log.warn(
                    f"Exclusion '{p}' uses a '?' wildcard — PAC and the "
                    "tunnel honor it, but Windows manual-mode bypass has "
                    "no '?' wildcard: in manual mode those hosts take an "
                    "extra hop through HookIP instead of going direct.")
            elif p.strip().rstrip(".") in ("*", "**"):
                self.log.warn(
                    "Exclusion '*' matches EVERY domain — all sites go "
                    "DIRECT (unfragmented) and HookIP will appear to do "
                    "nothing. Remove it unless you really mean that.")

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
            if getattr(cfg, "env_proxy", False):
                ok, detail = winproxy.set_user_env_proxy(
                    cfg.port, excluded=getattr(cfg, "excluded", None))
                if ok:
                    if "already set" not in str(detail).lower():
                        _armed_at = time.time()
                        _cli_msg = ("CLI-tool routing armed — " + detail
                                    + " Open a NEW terminal/process; "
                                    "already-running shells keep their "
                                    "old environment.")
                        if "NO_PROXY=*" in detail:
                            self.log.warn(_cli_msg)
                        else:
                            self.log.ok(_cli_msg)
                        self._warn_stale_cli_processes(_armed_at)
                else:
                    self.log.warn("CLI-tool routing could not be enabled: "
                                  + detail)
            else:
                cleared, detail = winproxy.clear_user_env_proxy(
                    cfg.port, excluded=getattr(cfg, "excluded", None))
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

    def _toggle_env_proxy(self):
        """Settings → 'Route CLI tools too' checkbox. Applies RIGHT AWAY:
        while the proxy is running the env entries are set/cleared at once;
        when stopped, the choice is just remembered (Start applies it).
        Nothing is clobbered: a pre-existing HTTP_PROXY from another tool
        makes the whole feature skip with an honest log line."""
        enable = bool(self.envproxy_var.get())
        prev = bool(self.cfg.env_proxy)
        self.cfg.env_proxy = enable
        if enable and self.running:
            ok, detail = winproxy.set_user_env_proxy(
                self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
            if ok:
                _armed_at = time.time()
                self._cfg_save()
                self.log.ok("CLI-tool routing ON — git/curl/pip/npm and "
                            "friends now connect through HookIP (newly "
                            "started processes; already-running shells "
                            "keep their old environment). " + detail)
                self._warn_stale_cli_processes(_armed_at)
            else:
                self.cfg.env_proxy = prev
                self.envproxy_var.set(prev)
                self.log.warn("Could not enable CLI-tool routing: " + detail)
            return
        if not enable and self.running:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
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
                ok, _detail = winproxy.set_autostart(True)
                if ok and missing:
                    self._ui_queue.put(("autostart_repaired", ()))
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

        def fetch(req, timeout=10):
            # A blocked API + two fallbacks used to hold "checking…" for
            # ~30 s. Cap the WHOLE check, not just each socket read.
            remaining = deadline - time.monotonic()
            if remaining <= 0.5:
                raise OSError("update-check deadline exceeded")
            timeout = min(timeout, remaining)
            # The system proxy may point at HookIP itself; if the request
            # fails mid-transition, retry DIRECT (no system proxy) so a
            # starting/stopping tunnel never fakes an 'offline' verdict.
            if isinstance(req, str):
                req = urllib.request.Request(
                    req, headers={"User-Agent": "HookIP-updater"})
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
                    headers={"User-Agent": "HookIP-updater"})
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
                headers={"User-Agent": "HookIP-updater", "Accept": "application/vnd.github+json"})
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
                remote_newer = App._ver_key(latest) > App._ver_key(__version__)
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
                            urllib.request.Request(
                                u, headers={"User-Agent": "HookIP-updater"}),
                            timeout=timeout), what)
                    return _check_final_url(urllib.request.urlopen(
                        urllib.request.Request(
                            u, headers={"User-Agent": "HookIP-updater"}),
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
                        "HookIP - update started",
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
                        notify.notify("HookIP - update install failed",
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

    def _lock_window_style(self):
        """Fullscreen is disabled, forever: strip WS_MAXIMIZEBOX from the
        window, which removes the maximize button and blocks Win+Up / title
        double-click maximizing. The window stays freely resizable."""
        try:
            import ctypes
            user32 = ctypes.windll.user32
            GWL_STYLE = -16
            WS_MAXIMIZEBOX = 0x00010000
            hwnd = user32.GetParent(self.root.winfo_id())
            if not hwnd:
                return
            style = user32.GetWindowLongW(hwnd, GWL_STYLE)
            if style & WS_MAXIMIZEBOX:
                user32.SetWindowLongW(hwnd, GWL_STYLE, style & ~WS_MAXIMIZEBOX)
        except Exception:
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


    @staticmethod
    def _vscrollbar(parent, widget):
        """Fast standard ttk UP/DOWN scrollbar wired to `widget`; the
        caller places it (pack it BEFORE the widget it scrolls)."""
        sb = ttk.Scrollbar(parent, command=widget.yview)
        widget.configure(yscrollcommand=sb.set)
        return sb

    @staticmethod
    def _hscrollbar(parent, widget):
        """Fast standard ttk LEFT/RIGHT scrollbar wired to `widget`."""
        sb = ttk.Scrollbar(parent, orient="horizontal", command=widget.xview)
        widget.configure(xscrollcommand=sb.set)
        return sb

    # ------------------------------------------------------------------
    def _style(self):
        s = ttk.Style(self.root)
        try:
            s.theme_use("clam")
        except tk.TclError:
            pass
        s.configure(".", background=BG, foreground=FG, fieldbackground=PANEL,
                    bordercolor="#2a3040", lightcolor=PANEL, darkcolor=PANEL)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                    padding=(14, 7), font=("Segoe UI", 10))
        s.map("TNotebook.Tab", background=[("selected", "#202634")],
              foreground=[("selected", ACCENT)])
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
        s.configure("Treeview", background="#0d1017", foreground=FG,
                    fieldbackground="#0d1017", rowheight=24, bordercolor="#2a3040",
                    lightcolor="#0d1017", darkcolor="#0d1017")
        s.map("Treeview", background=[("selected", "#2d3b5c")],
              foreground=[("selected", FG)])
        s.configure("Treeview.Heading", background="#202634", foreground=FG,
                    relief="flat", padding=(6, 5), font=("Segoe UI Semibold", 9))
        s.map("Treeview.Heading", background=[("active", "#2a3244")])

        # combobox dropdown list
        self.root.option_add("*TCombobox*Listbox.background", "#0d1017")
        self.root.option_add("*TCombobox*Listbox.foreground", FG)
        self.root.option_add("*TCombobox*Listbox.selectBackground", "#2d3b5c")
        self.root.option_add("*TCombobox*Listbox.selectForeground", FG)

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
        _btn_w = 21
        self.start_btn = tk.Button(self.head_actions, text="▶  Start",
                                   command=self.toggle,
                                   width=_btn_w,
                                   font=("Segoe UI Semibold", 12), bd=0,
                                   cursor="hand2", bg=BTN_OK, fg="white",
                                   activebackground=BTN_OK_HI,
                                   activeforeground="white", padx=10, pady=8)
        self.start_btn.grid(row=0, column=1, sticky="e")
        self.restore_btn = tk.Button(self.head_actions,
                                     text="↺  Restore internet",
                                     command=self._manual_restore,
                                     width=_btn_w + 2,
                                     font=("Segoe UI", 10), bd=0, cursor="hand2",
                                     bg="#202634", fg=FG,
                                     activebackground="#2a3244",
                                     activeforeground=FG, padx=8, pady=8)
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
        Tooltip(self.traffic_stat,
                "Session totals: open connections and bytes through "
                "HookIP. Click to open the Activity log (all levels).")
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
        self.err_stat = tk.Label(
            self.statusbar, text="Errors 0", bg=BG, fg=MUTED,
            font=("Segoe UI", 9), cursor="hand2")
        self.err_stat.pack(side="right", padx=(0, 8))
        tk.Label(self.statusbar, text="·", bg=BG, fg=MUTED,
                 font=("Segoe UI", 9)).pack(side="right", padx=2)
        Tooltip(self.err_stat,
                "Session errors. Click to open the Activity log filtered "
                "to errors only.")
        self.err_stat.bind("<Button-1>",
                           lambda _e: self._show_status_log("Errors only"))
        try:
            self.root.after(1200, self._statusbar_tick)
        except (tk.TclError, RuntimeError):
            pass

        nb = ttk.Notebook(self.root)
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
                           ("diagf", " Diagnostics ")):
            holder = ttk.Frame(nb, style="Card.TFrame", padding=0)
            nb.add(holder, text=label)
            setattr(self, "_" + key + "_holder", holder)
            if key == "logf":
                self._log_tab = str(holder)
            if key == "diagf":
                self._diag_tab = str(holder)
        self._tab_builders = {"logf": self._build_log_tab,
                              "setf": self._build_settings_tab,
                              "diagf": self._build_diag_tab}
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
            dsb = self._vscrollbar(holder, dcanvas)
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
                dcanvas.yview_scroll(-1 if e.delta > 0 else 1, "units")
                return "break"

            dash_body.bind("<Configure>", _dsync, add="+")
            dcanvas.bind("<Configure>", _dfit, add="+")
            dcanvas.bind("<MouseWheel>", _dwheel)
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
        def _dom_ywheel(event):
            try:
                _num = getattr(event, "num", 0)
                step = (-3 if _num == 4 or (not _num and getattr(event, "delta", 0) > 0) else 3)
                self.dom_tree.yview_scroll(step, "units")
            except tk.TclError:
                pass
            return "break"
        for _w in (dom_sb_y,):
            try:
                _w.bind("<MouseWheel>", _dom_ywheel, add="+")
                _w.bind("<Button-4>", _dom_ywheel, add="+")
                _w.bind("<Button-5>", _dom_ywheel, add="+")
            except (tk.TclError, AttributeError):
                pass
        self.dom_tree.pack(fill="both", expand=True)
        self.dom_empty = tk.Label(
            self.dom_tree,
            text="No domains yet — start HookIP and browse normally.",
            bg="#0d1017", fg=MUTED, font=("Segoe UI", 9))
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
        if self._compact_ui:
            # wheel over a card/label must scroll the compact dashboard
            # (Tk events do not bubble to the canvas parent)
            def _bind_dash_wheel(w):
                try:
                    w.bind("<MouseWheel>", _dwheel, add="+")
                except tk.TclError:
                    pass
                for _child in w.winfo_children():
                    _bind_dash_wheel(_child)
            _bind_dash_wheel(dash_body)
        self._dash_ready = True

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
                                   insertbackground=FG, selectbackground=SELECT_BG,
                                  selectforeground=SELECT_FG, width=16,
                                   relief="flat", highlightthickness=1,
                                   highlightbackground="#2f3a50",
                                   highlightcolor="#4a5a78")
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
        Tooltip(copy_btn, "Copy the complete log to the clipboard.")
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
        self.log_text = tk.Text(logwrap, bg="#0d1017", fg=FG, insertbackground=FG,
                          selectbackground=SELECT_BG, selectforeground=SELECT_FG,
                                font=("Consolas", 9), state="disabled", wrap="none",
                                height=10)
        # Win7-style blue scrollbars, BOTH directions: the log pane had
        # only a horizontal bar (and no vertical at all — long sessions
        # were scroll-by-wheel-only)
        sb_y = self._vscrollbar(logwrap, self.log_text)
        sb_x = self._hscrollbar(logwrap, self.log_text)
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
        def _wheel_y(event):
            # ttk scrollbars have no default wheel binding: scrolling
            # while the pointer sits on the bar did nothing, which read
            # as a dead up/down arrow. Drive the widget explicitly.
            _stamp()
            try:
                _num = getattr(event, "num", 0)
                step = (-3 if _num == 4
                        or (not _num and getattr(event, "delta", 0) > 0)
                        else 3)
                _logt.yview_scroll(step, "units")
            except tk.TclError:
                pass
            return "break"
        def _wheel_x(event):
            # SHIFT+WHEEL / horizontal trackpad: stamp the gesture and
            # move the Text horizontally. Some Tk builds have no default
            # Shift-wheel mapping, and without the stamp the pump would
            # keep inserting while the user scrolls sideways.
            _stamp()
            try:
                _num = getattr(event, "num", 0)
                step = (-1 if _num == 4
                        or (not _num and getattr(event, "delta", 0) > 0)
                        else 1)
                _logt.xview_scroll(step, "units")
            except tk.TclError:
                pass
            return "break"
        for _w in (_logt,):
            try:
                _w.bind("<MouseWheel>", _stamp, add="+")
                _w.bind("<Button-4>", _stamp, add="+") # X11 wheel
                _w.bind("<Button-5>", _stamp, add="+")
            except (tk.TclError, AttributeError):
                pass
        for _w in (sb_y,):
            try:
                _w.bind("<MouseWheel>", _wheel_y, add="+")
                _w.bind("<Button-4>", _wheel_y, add="+")
                _w.bind("<Button-5>", _wheel_y, add="+")
            except (tk.TclError, AttributeError):
                pass
        for _w in (sb_x,):
            try:
                _w.bind("<MouseWheel>", _wheel_x, add="+")
                _w.bind("<Button-4>", _wheel_x, add="+")
                _w.bind("<Button-5>", _wheel_x, add="+")
            except (tk.TclError, AttributeError):
                pass
        for _w in (_logt, sb_y, sb_x):
            try:
                _w.bind("<Shift-MouseWheel>", _wheel_x, add="+")
                _w.bind("<Shift-Button-4>", _wheel_x, add="+")
                _w.bind("<Shift-Button-5>", _wheel_x, add="+")
            except (tk.TclError, AttributeError):
                pass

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
        sb_y.pack(side="right", fill="y")
        self.log_text.pack(side="top", fill="both", expand=True)
        sb_x.pack(side="bottom", fill="x")
        Tooltip(self.log_text,
                "Live log view — filtered by the 'Show' selector above. "
                "Use 'Save log…' for the complete unfiltered (decrypted) "
                "file; colors: blue = DNS, teal = resolves, dim = "
                "per-connection detail.")
        for tag, color in (("info", FG), ("ok", OK), ("warn", WARN),
                           ("error", ERR), ("debug", MUTED)):
            self.log_text.tag_configure(tag, foreground=color)
        self.log_text.tag_configure("ts", foreground=TS)
        # semantic sub-colors so the debug stream stays scannable:
        #   DoH lookups  = soft blue · resolved IPs = teal · fragment/relay
        #   bookkeeping = dim gray · failures stay amber/red
        self.log_text.tag_configure("doh", foreground=INFO)
        self.log_text.tag_configure("res", foreground=TEAL)
        self.log_text.tag_configure("dim", foreground=DIM)
        self.log_text.tag_configure("connok", foreground="#6ea86e")
        # 🔍 Find matches get a background highlight (a live filter can
        # hide WHY a line matched — the mark keeps the hit visible)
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
            def _apply_sync():
                _ssync_after[0] = None
                try:
                    canvas.configure(scrollregion=canvas.bbox("all"))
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
                _reflow_columns()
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

        def _wheel(event):
            canvas.yview_scroll(
                -1 if getattr(event, "delta", 0) > 0 else 1, "units")
            return "break"

        inner.bind("<Configure>", _sync_scroll, add="+")
        canvas.bind("<Configure>", _fit_width, add="+")
        canvas.bind("<MouseWheel>", _wheel)
        inner.bind("<MouseWheel>", _wheel)
        vbar.bind("<MouseWheel>", _wheel, add="+")
        vbar.bind("<Button-4>", _wheel, add="+")
        vbar.bind("<Button-5>", _wheel, add="+")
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

        def _reflow_columns(_e=None):
            nonlocal _stacked
            try:
                width = canvas.winfo_width()
            except tk.TclError:
                return
            # Canvas width, not window width: the 820 px default leaves
            # ~776 px of settings canvas, enough for two ~376 px columns.
            # Only the smallest supported window stacks.
            want = width < 700
            if want == _stacked:
                return
            _stacked = want
            left.pack_forget()
            right.pack_forget()
            if want:
                left.pack(fill="x")
                right.pack(fill="x", pady=(6, 0))
            else:
                left.pack(side="left", fill="both", expand=True,
                          padx=(0, 24))
                right.pack(side="left", fill="both", expand=True)

        # PRE-DRAW REFIT HOOK: _after_resize/_pre_apply can apply the real
        # canvas width once a gesture ends, even if the last <Configure>
        # raced the canvas geometry.
        self._settings_canvas = canvas
        self._settings_window_id = window_id
        self._settings_reflow = _reflow_columns

        grid = left

        def add_row(label, widget, row):
            tk.Label(grid, text=label, bg=PANEL, fg=MUTED, anchor="e", width=16)\
                .grid(row=row, column=0, sticky="e", padx=(0, 8), pady=3)
            widget.grid(row=row, column=1, sticky="w", pady=3)
            self.set_widgets.append(widget)

        def add_section(text, row):
            tk.Label(grid, text=text, bg=PANEL, fg=ACCENT,
                     font=("Segoe UI Semibold", 10), anchor="w")\
                .grid(row=row, column=0, columnspan=2, sticky="w",
                      pady=(5, 1))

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
                "Picks a random free port near the default (9000–9899),\n"
                "verified with the same exclusive bind Start uses, and\n"
                "fills the field. Use when the current port is taken.",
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
        self.doh_var = tk.BooleanVar(value=self.cfg.doh_enabled)
        doh_c = ttk.Checkbutton(grid, text="Use DNS-over-HTTPS (recommended)",
                                variable=self.doh_var)
        add_row("Secure DNS", doh_c, 7)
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
        add_section("App behavior", 0)
        self.verbose_var = tk.BooleanVar(value=self.cfg.verbose)
        verb_c = ttk.Checkbutton(grid, text="Verbose log",
            variable=self.verbose_var,
            command=self._toggle_verbose)
        add_row("Logging", verb_c, 1)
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
        add_row("Log retention", ret_row, 2)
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
        add_row("Persistence", rem_c, 3)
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
        add_row("Window", tray_c, 4)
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
        add_row("Startup", auto_c, 5)

        self.envproxy_var = tk.BooleanVar(value=bool(getattr(self.cfg, "env_proxy", False)))
        envp_c = ttk.Checkbutton(
            grid, text="Route CLI tools",
            variable=self.envproxy_var, command=self._toggle_env_proxy)
        add_row("CLI tools", envp_c, 6)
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

        upd = tk.Frame(grid, bg=PANEL)
        # Buttons share the top line; the status text goes BELOW them. The
        # old one-line row (check + status + download) was wider than a
        # half-column and clipped the Download button at the default size.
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
                                     justify="left")
        self.update_label.pack(side="top", fill="x", pady=(3, 0))
        Tooltip(self.update_label,
                "Live result of the last update check: 'up to date', "
                "'update available: vX', 'checking…', 'offline — will "
                "re-check later', 'update check failed (HTTP …) — will "
                "retry', 'private repo — works once public', or 'build "
                "ahead of GitHub' for a local build newer than any "
                "published release.")
        add_section("Maintenance", 7)
        add_row("Updates", upd, 8)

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
        add_row("Uninstall", del_row, 9)

        tk.Label(setf, text="Excluded domains", bg=PANEL, fg=ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w",
                                                     pady=(8, 0))
        row = tk.Frame(setf, bg=PANEL)
        tk.Label(row, text="One per line; wildcards like *.example.com work.\n"
                           "These sites skip HookIP completely — useful for\n"
                           "banking apps or anything that dislikes modified\n"
                           "handshakes.",
                 bg=PANEL, fg=MUTED, justify="left").pack(side="left")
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
                                   font=("Segoe UI", 8), anchor="w")
        self.excl_count.pack(fill="x", pady=(2, 0))
        Tooltip(self.excl_count,
                "Live count of parsed exclusion patterns (comments and "
                "blank lines excluded). * and ? are wildcards; a bare "
                "domain also covers its subdomains.")
        self.excl_text = tk.Text(exclwrap, bg="#0d1017", fg=FG, insertbackground=FG,
                          selectbackground=SELECT_BG, selectforeground=SELECT_FG,
                                 font=("Consolas", 9), height=3)
        self.excl_text.insert("1.0", "\n".join(self.cfg.excluded))
        sb_excl = self._vscrollbar(exclwrap, self.excl_text)
        sb_excl.pack(side="right", fill="y")
        try:
            sb_excl.bind("<MouseWheel>", lambda e: self.excl_text.yview_scroll(-1 if getattr(e, "delta", 0) > 0 else 1, "units") or "break", add="+")
        except (tk.TclError, AttributeError):
            pass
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
        # (inputs keep their own wheel behaviour: a combobox wheel must
        # not scroll the pane under the user's selection).
        def _bind_settings_wheel(w):
            if not isinstance(w, (ttk.Entry, ttk.Combobox, tk.Entry,
                                  tk.Text)):
                try:
                    w.bind("<MouseWheel>", _wheel, add="+")
                except (tk.TclError, AttributeError):
                    pass
            for child in w.winfo_children():
                _bind_settings_wheel(child)
        _bind_settings_wheel(inner)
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
        for cid, text, w, minw, stretch in (
                ("check", "Check", 210, 125, False),
                ("result", "Result", 80, 60, False),
                ("details", "Details", 420, 190, True)):
            self.diag_tree.heading(cid, text=text)
            self.diag_tree.column(cid, width=w, minwidth=minw, anchor="w",
                                  stretch=stretch)
        self.diag_tree.tag_configure("section", font=("Segoe UI Semibold", 9),
                                     background="#1b2130")
        self.diag_tree.tag_configure("ok", foreground=OK)
        self.diag_tree.tag_configure("fail", foreground=ERR)
        self.diag_tree.tag_configure("warn", foreground=WARN)
        self.diag_tree.tag_configure("info", foreground=MUTED)
        diag_sb_y = self._vscrollbar(diagf, self.diag_tree)
        diag_sb_y.pack(side="right", fill="y", pady=(8, 0))
        self.diag_tree.pack(fill="both", expand=True, pady=(8, 0))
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

        for _w in (self.diag_tree, diag_sb_y):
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
            tk.Button(box, text="Retry", command=lambda: self._retry_tab(
                      key, label), bg="#202634", fg=FG, bd=0,
                      padx=16, pady=5, activebackground="#2a3244",
                      activeforeground=FG, cursor="hand2").pack(pady=14)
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
            try:
                self.log.error(
                    f"Settings prefetch failed — the tab will retry when "
                    f"opened ({type(exc).__name__}: {exc}).")
            except Exception:
                pass
            return
        self._built_tabs.add("setf")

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
               "Diagnostics": "diagf"}.get(txt.split()[0] if txt else "")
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
                try:
                    self.root.after(40, self._pre_apply)
                except (tk.TclError, RuntimeError, AttributeError):
                    pass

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

    def _flash_stat(self, key):
        """A 180 ms white flash when a dashboard number changes -
        the at-a-glance feedback that live traffic is being counted."""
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
        if self.running or not winproxy.is_stale_hookip(cur, self.cfg.port,
                                                        self.pac_token):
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
        # no (usable) backup, but the registry still points at our own port —
        # exact match for this session, or the SELF-IDENTIFYING PAC URL of a
        # crashed older session (different port/token, no backup left).
        # BEFORE wiping to direct: the plaintext recovery script may have
        # survived the crash even though the encrypted backup did not —
        # it holds the user's REAL originals (restore-to-direct would
        # throw them away).
        port_s = f"127.0.0.1:{self.cfg.port}"
        if port_s in str(cur.get("ProxyServer") or "") or \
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
                            excluded=getattr(self.cfg, "excluded", None))
                        if cleared:
                            self.log.ok("Stale CLI-tool environment entries "
                                        "cleared too (" + detail + ").")
                    except Exception:
                        pass
                    self.log.ok("Stale proxy backup discarded — the system "
                                "proxy no longer points at HookIP, so there "
                                "is nothing to restore. Your current "
                                "settings were left untouched.")
            elif winproxy._is_ours(cur, self.cfg.port, self.pac_token) or \
                    winproxy.looks_like_ours(cur):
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
                        excluded=getattr(self.cfg, "excluded", None))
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
                        excluded=getattr(self.cfg, "excluded", None))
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
            return
        cfg = self.cfg
        # per-field validation: the old shared try/except named the PORT
        # field for fragment errors like 0 or 256 (its range test chained
        # through `1 <= bad <= 65535`, which a bad fragment value fails)
        try:
            port = int(self.port_var.get())
            if not (1 <= port <= 65535):
                raise ValueError(port)
            cfg.port = port
        except ValueError:
            self.log.error("Local port must be a number from 1 to 65535 "
                           f"(you typed \"{self.port_var.get()}\").")
            self.log.info("Check the red-highlighted field in Settings.")
            self._reveal_on_start_error()
            return
        try:
            frag = int(self.frag_var.get())
            if not (1 <= frag <= 255):
                raise ValueError(frag)
            cfg.fragment_size = frag
        except ValueError:
            self.log.error("Fragment size must be 1-255 "
                           f"(you typed \"{self.frag_var.get()}\").")
            self.log.info("Check the red-highlighted field in Settings.")
            self._reveal_on_start_error()
            return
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
        cfg.upstream_failover = bool(self.upfailover_var.get())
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

        # everything above is instant (UI reads + registry-only detection);
        # from here on the Start is heavy (encrypted backup, restore
        # script with fsync, DPAPI config save, watchdog, toast) — repaint
        # the 'Starting…' state FIRST, then run phase 2
        self._starting = True
        self._start_aborted = False
        self._start_t0 = time.time()
        self._set_running_ui(False, starting=True)
        try:
            self.root.after(30, self._start_proxy_go, prev, net_proxy)
        except (tk.TclError, RuntimeError):
            self._starting = False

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
        if (getattr(self, "_close_done", False)
                or getattr(self, "_start_aborted", False)
                or (getattr(self, "_closing", None)
                    and self._closing.is_set())):
            # ABORTED (Stop pressed during 'Starting…', or the app is
            # closing): never engage the system proxy for a start the user
            # cancelled — that used to leave Windows pointed at HookIP
            # right after they pressed Stop.
            self._starting = False
            self._start_aborted = False
            self._set_running_ui(False)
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

        # system proxy + crash safety
        try:
            self.log.info("Current system proxy: " + winproxy.describe(winproxy.read_current(), self.pac_token))
            # on restricted networks DIRECT is blocked: keep excluded domains
            # OUT of the bypass lists or they would break (round-2 finding)
            bypass = None if net_proxy else cfg.excluded
            _t_sys = time.perf_counter()
            self._apply_proxy_settings(cfg, bypass)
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
        self._warn_filter_dns()
        self._set_running_ui(True)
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
            self.log.warn(
                f"Windows WinHTTP proxy is set to {_wh} — apps that use "
                "the service-level proxy (some games, launchers, "
                "updaters) bypass HookIP and hit it directly"
                + ("; NOTHING is listening there, so those apps get "
                   "'connection refused' until it is cleared"
                   if stale else "") +
                ". If an app refuses to connect while HookIP is on, "
                "clear it in an ADMIN terminal: 'netsh winhttp "
                "reset proxy'.")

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
                    winproxy.clear_user_env_proxy(
                        self.cfg.port,
                        excluded=getattr(self.cfg, "excluded", None))
                except Exception:
                    pass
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
        (undefined behaviour, can crash the interpreter).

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
                    if not winproxy._is_ours(
                            cur, self._live_port or self.cfg.port,
                            self.pac_token) or reason:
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
        threading.Thread(target=self._redetect_on_network_change,
                         daemon=True).start()
        threading.Thread(target=self._captive_probe, daemon=True).start()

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
                    self.vpn_pill.pack_forget()
                except tk.TclError:
                    pass
        except (tk.TclError, RuntimeError):
            pass

    def _apply_proxy_settings(self, cfg, bypass=None, fresh=True):
        # ONE apply call; the returned dict records the state HookIP
        # just wrote: the drift check compares the live registry against
        # this snapshot — _is_ours alone stays quiet when a foreign tool
        # flips ProxyEnable to 0 or appends a ProxyOverride entry (both
        # silently bypass the tunnel). A DOUBLE apply call used to run
        # the backup twice per start (two restore.cmd writes per Start).
        applied = (winproxy.apply_manual(cfg.port, bypass=bypass, fresh=fresh)
                   if cfg.proxy_mode == "manual" else
                   winproxy.apply_pac(cfg.port, self.pac_token, fresh=fresh)
                   if cfg.proxy_mode == "pac" else
                   winproxy.apply_both(cfg.port, self.pac_token,
                                       bypass=bypass, fresh=fresh))
        self._applied_vals = (dict(applied)
                              if isinstance(applied, dict)
                              else getattr(self, "_applied_vals", None))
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
                _tok = str(getattr(self, "pac_token", "") or "")
                if _tok and _tok in want and _tok in have:
                    continue
            if want != have:
                if name == "ProxyEnable" and want == "1" and have == "0":
                    return "ProxyEnable was turned OFF while HookIP was "                            "running (all apps bypass HookIP)"
                if name == "ProxyOverride":
                    return "ProxyOverride (bypass list) was changed while "                            "HookIP was running"
                return f"{name} was changed while HookIP was running"
        if not getattr(self, "_restore_cmd_skip", False) and                 not os.path.isfile(winproxy.RESTORE_CMD):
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
            self.root.after(0, self._hard_stop_for_debugger)
        elif attached and now - getattr(self, "_dbg_attach_at", 0) >                 self._ANTITAMPER_ATTACH_TOAST:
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

    def _warn_filter_dns(self):
        """One clear notice when the machine uses a filtering DNS provider.

        Cisco Umbrella/OpenDNS on the interface is invisible until a blocked
        site refuses to connect; secure DNS bypasses the filter, but if DoH
        is blocked the user needs the why and the direct escape hatch.
        """
        if getattr(self, "_filter_dns_warned", False):
            return
        try:
            from .winproxy import dns_servers as _dns_servers
            from .doh import is_filter_dns_server
            found = [s for s in _dns_servers() if is_filter_dns_server(s)]
        except Exception:      # noqa: BLE001 - detection is best-effort
            found = []
        if not found:
            return
        self._filter_dns_warned = True
        try:
            self.log.warn(
                "Filtering DNS detected (Cisco Umbrella/OpenDNS: "
                + ", ".join(found[:3]) + "). Secure DNS bypasses this "
                "filter; if a site is still blocked while HookIP runs, "
                "right-click its Activity-log line and choose "
                "'Exclude this site (goes direct)', or turn on "
                "Secure DNS in Settings.")
        except Exception:      # noqa: BLE001
            pass

    def _system_proxy_guards(self):
        """DESYNC WATCH (crash-safety mirror) + silent-bypass guards, run
        every dashboard tick while HookIP is running (each read is ~µs).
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
                try:
                    self._set_bypass_state(False)
                except AttributeError:   # fake/headless test app
                    pass
            else:
                # debounce: HookIP itself re-applies every minute, so a
                # single tick during that window is not a persistent bypass
                self._bypass_seen = getattr(self, "_bypass_seen", 0) + 1
                if self._bypass_seen >= 2:
                    try:
                        self._set_bypass_state(True)
                    except AttributeError:
                        pass
        foreign_pac_now = False
        if cur is not None and cfg.proxy_mode in ("manual", "both"):
            _ac = str(cur.get("AutoConfigURL") or "")
            foreign_pac_now = bool(_ac) and not (
                self.pac_token and self.pac_token in _ac
                and _ac.endswith(".pac"))
        # HOOKIP MUST WIN, NOT JUST WARN: the 60 s network watcher was the
        # only repair path, so Windows/a policy tool could outrank HookIP
        # (ProxyEnable OFF, a foreign PAC, a rewritten override) for up to
        # a minute. The fast guard confirms a persistent drift on two
        # ticks (1 s) and queues the same repair; the 300 ms debounce in
        # _confirm_proxy_drift still absorbs a tool writing mid-change.
        _drift_needed = bool(cur is not None and (
            ours_now is False or tamper_now or foreign_pac_now))
        if cur is not None:
            if _drift_needed:
                if foreign_pac_now:
                    # the earlier block only counted _is_ours failures
                    self._bypass_seen = getattr(self, "_bypass_seen", 0) + 1
                if (self._bypass_seen >= 2
                        and not getattr(self, "_drift_queued", False)):
                    self._drift_queued = True
                    self._ui_queue.put((
                        "reapply_drift",
                        ("a foreign PAC script (AutoConfigURL) outranks the "
                         "manual proxy" if foreign_pac_now else None,)))
            else:
                self._drift_queued = False
        if ours_now is False and not foreign_pac_now:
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
        if getattr(cfg, "env_proxy", False):
            try:
                env = winproxy._read_env_values()
                rec = winproxy._env_record()
                absent, foreign = [], []
                for n in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
                    v = env.get(n, "")
                    if winproxy._is_our_env_value(
                            n, v, port=cfg.port, recorded=rec,
                            excluded=getattr(cfg, "excluded", None)):
                        continue                   # ours, correct port
                    if v:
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
                if foreign and now_ts - getattr(
                        self, "_env_warn_at", 0) > 300:
                    self._env_warn_at = now_ts
                    self.log.warn(
                        "Another tool set its own "
                        + ", ".join(foreign) + " — CLI-tool routing is NOT "
                        "active for those (HookIP never overwrites another "
                        "tool's values). Turn the setting off if you want "
                        "to keep that tool's configuration.")
                elif absent and now_ts - getattr(
                        self, "_env_warn_at", 0) > 300:
                    ok, detail = winproxy.set_user_env_proxy(
                        cfg.port, excluded=getattr(cfg, "excluded", None))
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
            if now - getattr(self, "_drift_pause_warn_at", 0) >                     App._DRIFT_REPAIR_WINDOW:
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
                ensure_pair()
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
        save() returns True/False and never raises; repeated failures
        must not spam the log. A DETECTED upstream is runtime-only: it
        is swapped out for the user's own value while the file is
        written, then put back (persisting it would chain HookIP
        through a dead LAN proxy on the next launch at home)."""
        ok = True
        runtime_up = str(getattr(self.cfg, "upstream_proxy", "") or "")
        detected = getattr(self, "_detected_upstream", None)
        user_up = getattr(self, "_user_upstream", None)
        swap_out = (runtime_up and detected and runtime_up == detected
                    and runtime_up != user_up)
        if swap_out:
            self.cfg.upstream_proxy = user_up or ""
        try:
            try:
                ok = self.cfg.save()
            except Exception as exc:  # noqa: BLE001 — defensive
                ok = False
                if not getattr(self.cfg, "last_save_error", None):
                    self.cfg.last_save_error = f"{type(exc).__name__}: {exc}"
        finally:
            if swap_out:
                self.cfg.upstream_proxy = runtime_up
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
                self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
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
            return
        if not self.running:
            return
        self.running = False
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
        try:
            # _live_port is deliberately KEPT across Stop: the next Start
            # can then log 'port switched: a → b' for the diagnostics
            self.watchdog.stop()
            # clear_runonce comes AFTER the restore attempts: it deletes
            # restore.cmd, so calling it first made the restore_from_cmd
            # fallback below DEAD — the script was always already gone
            restored = winproxy.restore_from_file()
            if not restored and winproxy.has_backup():
                # the backup EXISTS but could not be applied (degraded key
                # session): the plaintext recovery script written next to
                # it holds the same original values (credentials stripped)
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
        # the app (not proxy.stop()) persists strategy memory AFTER the
        # system proxy is back — stop() itself must not do disk I/O
        try:
            if proxy:
                proxy.persist_strat_memory()
        except Exception:
            pass
        # CLI-tool routing: the env entries MUST NOT outlive the proxy —
        # a stale HTTP_PROXY pointing at a dead port would break git/curl/
        # pip wholesale. Value-matched removal never touches a foreign entry.
        try:
            cleared, detail = winproxy.clear_user_env_proxy(
                self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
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

    def _sleep_gap_watch(self):
        """Fallback sleep detection: notice a WALL-CLOCK gap on the UI thread.

        A WNDPROC delivered PBT_APMSUSPEND is the primary signal, but it can
        be missed (hybrid/modern standby can resume a process without a
        matching power broadcast, RDP sessions, a crashed watcher). The
        monotonic clock KEEPS RUNNING through a suspend while a 2.5 s timer
        does not, so a gap of >= 12 s here means the machine slept.
        False positives must not act: the caller only arms the SAME
        post-resume cache reset and never touches the system proxy.
        """
        try:
            if getattr(self, "_closing", None) and self._closing.is_set():
                return
            _now = time.monotonic()
            _wall = time.time()
            _last = getattr(self, "_gap_watch_at", None)
            self._gap_watch_at = _now
            if _last is not None and (_now - _last) >= 12.0:
                self.log.info(
                    f"System wake detected after a {_now - _last:.0f} s "
                    "pause (sleep/standby) — re-checking the network.")
                self._post_wake_recovery()
            self._gap_watch_wall = _wall
            self.root.after(2500, self._sleep_gap_watch)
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
        self._display_sig = None      # force the display watcher to re-read
        self._monitor_count = None
        self._pre_apply_tries = 0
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
            plan = _display_metrics(self.root)
            sig = self._display_signature(plan)
            # COUNT MONITORS TOO: plugging in a second screen can leave the
            # work area and the window untouched, so the old signature was
            # blind to it — yet a maximized window must be re-fitted to the
            # monitor it now lives on.
            if sig != getattr(self, "_display_sig", None):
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
        # a new present is new work: do not let an exhausted pre-draw
        # budget from the previous gesture suppress this one
        self._pre_apply_tries = 0
        self._resize_until = 0.0
        self._move_until = 0.0
        App._statusbar_reflow(self)
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        try:
            if self.nb.select() == getattr(self, "_dash_tab", ""):
                self._dash_schedule(0)
            self._schedule_log_pump(0)
        except (tk.TclError, RuntimeError, AttributeError):
            pass

    def _on_root_configure(self, event=None):
        """Mark an active window resize; heavy widgets defer their paint."""
        try:
            if event is not None and getattr(event, "widget", None) is not self.root:
                return
            # MOVING the window also emits <Configure>; its width/height do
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

    def _after_move(self):
        """One coalesced repaint after the last position-only Configure.

        Moving a window fires hundreds of Configure events while its size
        is unchanged. Heavy widgets defer while `_move_until` is live; the
        old code had no wake-up timer for a move, so the dashboard could
        wait for its next 0.5–1 s cadence and the log waited for unrelated
        traffic. Repaint once real movement has settled.
        """
        self._move_after = None
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        if App._animating(self):
            self._defer_until_animation_end()
            return
        _now = time.monotonic()
        if (_now < getattr(self, "_move_until", 0.0)
                or _now < getattr(self, "_resize_until", 0.0)):
            try:
                self._move_after = self.root.after(80, self._after_move)
            except (tk.TclError, RuntimeError):
                self._move_after = None
            return
        # a finished gesture is NEW work: give the pre-draw chain a fresh
        # budget even if an earlier, still-skipping pass exhausted it.
        self._pre_apply_tries = 0
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        try:
            self._refresh_dashboard()
            self._schedule_log_pump(0)
            _schedule_diag(self, 0)
        except (tk.TclError, RuntimeError, AttributeError):
            pass      # headless/duck-typed test App without these helpers
        # AUTO PRE-APPLY: anything the skipped frames left dirty must not
        # wait for the next scheduled tick. If a gesture hid the target or
        # a guard skipped the render, re-run one more short idle pass.
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            try:
                self.root.after(40, self._pre_apply)
            except (tk.TclError, RuntimeError, AttributeError):
                pass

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
            if w > 1:
                canvas.itemconfigure(wid, width=w)
                canvas.configure(scrollregion=canvas.bbox("all"))
                reflow = getattr(self, "_settings_reflow", None)
                if reflow is not None:
                    reflow()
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
        self._move_after = None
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
        # a guard may have skipped this pass too (tab hidden / gesture)
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            try:
                self.root.after(40, self._pre_apply)
            except (tk.TclError, RuntimeError, AttributeError):
                pass
        else:
            self._pre_apply_tries = 0

    def _after_resize(self):
        """One refresh 230 ms after the LAST resize event."""
        self._resize_after = None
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
        self._pre_apply_tries = 0
        App._statusbar_reflow(self)    # deferred traffic segment, once
        try:
            self._refit_settings()
        except (AttributeError, tk.TclError, RuntimeError):
            pass
        try:
            self._refresh_dashboard()
            self._schedule_log_pump(0)
        except (tk.TclError, RuntimeError, AttributeError):
            pass
        # AUTO PRE-APPLY after a resize as well (was skipped while busy)
        if getattr(self, "_dash_dirty", False) or getattr(self, "_log_dirty", False):
            try:
                self.root.after(40, self._pre_apply)
            except (tk.TclError, RuntimeError, AttributeError):
                pass

    def _reflow_header(self, event=None):
        """At narrow widths the port badge is the first thing to go:
        with a VPN/update pill on the right, keeping it would push the
        header controls into each other. Re-show it when there is room."""
        try:
            width = event.width if event is not None else self.root.winfo_width()
        except (tk.TclError, AttributeError):
            return
        # Keep the port visible at the 820 px default; only the smallest
        # supported width drops it (Start/Restore + a long VPN/update pill
        # need the space there).
        narrow = width < 800
        if narrow == getattr(self, "_header_narrow", False):
            return
        self._header_narrow = narrow
        try:
            # at the narrow end the two action buttons must still fit with
            # the brand/status: shorten only the Restore label (Start/Stop
            # must stay unmistakable) and keep the gutter from the cluster
            _rb = getattr(self, "restore_btn", None)
            if _rb is not None and narrow:
                _rb.configure(text="↺ Restore")
            elif _rb is not None:
                _rb.configure(text="↺  Restore internet")
            if narrow:
                # unconditional: the first Configure can fire BEFORE the
                # badge is mapped, and the winfo_ismapped() guard then
                # skipped the hide for the rest of the session
                self.port_badge.pack_forget()
            elif not self.port_badge.winfo_ismapped():
                self.port_badge.pack(side="left")
        except (tk.TclError, AttributeError):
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

    def _log_pressure(self):
        """True while the long-session log is in bounded/busy mode."""
        return (time.monotonic() < getattr(self, "_log_fallback_until", 0.0)
                or bool(getattr(self, "_resource_hot", False)))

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
        """Short launch entrance: alpha 0.55 -> 1 over ~100 ms with an
        ease-out curve, then a compact dashboard-card bloom. Starting
        partially visible avoids the old white/black flash and the
        invisible-window gap if the first paint is slow. Animations are
        skipped when Windows says to reduce motion or the session is RDP.

        Performance: 7 alpha ticks + 3 bloom steps per card. Nothing runs
        once the app is idle."""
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
            self.root.attributes("-alpha", 0.65)
        except (tk.TclError, AttributeError):
            return

        # TIME-BASED, not tick-based: if one paint stalls, the next frame
        # jumps to the correct spring position instead of stretching the
        # animation and making the window feel sluggish. The curve comes
        # from the C++ helper when available (Python fallback identical).
        start = time.monotonic()
        # 0.12 s / 7 frames looked like a time-lapse (each frame was a
        # visible alpha jump). 0.22 s at 12 ms is ~18 steps: smooth at
        # 60 Hz without delaying the window (it is visible from the first
        # frame at 65%). The bloom below extends the quiet window.
        duration = 0.22
        self._anim_until = start + duration + 0.38

        def step():
            try:
                if getattr(self, "_closing", None) and self._closing.is_set():
                    return
                p = (time.monotonic() - start) / duration
                if p >= 1.0:
                    self.root.attributes("-alpha", 1.0)
                    self._drop_layered_window()
                    self._launch_card_bloom()
                    # keep heavy redraws out until the cards settle
                    self.root.after(360, self._end_launch_animation)
                    return
                # BASE MATCHES THE SET START ALPHA: the old 0.55 formula
                # dropped the first frame from 0.65 to 0.55 before rising,
                # a visible flicker on the very first painted frame.
                alpha = 0.65 + 0.35 * _nativeparser.spring01(p)
                self.root.attributes("-alpha", alpha)
                self.root.after(12, step)
            except (tk.TclError, AttributeError, RuntimeError):
                try:
                    self.root.attributes("-alpha", 1.0)
                    self._drop_layered_window()
                except Exception:
                    pass

        try:
            self.root.after(10, step)
        except tk.TclError:
            pass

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
        if not surfaces or not self._motion_ok():
            return
        try:
            if self.root.state() != "normal":
                return
        except (tk.TclError, AttributeError):
            return
        start = "#141a27"
        final = "#1b2130"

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

        def animate(idx, step_no, card, labels):
            try:
                if getattr(self, "_closing", None) and self._closing.is_set():
                    return
                if step_no > 3:
                    colour = final
                else:
                    colour = _mix(
                        start, final,
                        _nativeparser.spring01(step_no / 3.0))
                card.configure(bg=colour)
                for lbl in labels:
                    lbl.configure(bg=colour)
                if step_no < 3:
                    self.root.after(
                        20, lambda: animate(idx, step_no + 1, card, labels))
            except (tk.TclError, AttributeError, RuntimeError):
                pass

        try:
            for idx, (card, labels, _final_bg) in enumerate(surfaces):
                card.configure(bg=start)
                for lbl in labels:
                    lbl.configure(bg=start)
                self.root.after(
                    30 + idx * 28, lambda i=idx, c=card, ls=labels:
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
        self.nb.select(0 if running else self.nb.index(self.nb.select()))

    @staticmethod
    def _log_semantic_tag(msg):
        """Extra color tag for known debug-stream patterns."""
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

    def _render_log_entries(self, entries):
        """THE one insert path for the on-screen log (pump + filter
        re-render both call it — two independent inserters used to drift).
        Emits '[ts] [glyph]msg' with the level tag, the semantic tag and
        the 🔍 Find highlight."""
        q = getattr(self, "_log_query", "")
        for level, ts, msg, _date in entries:
            glyph = self._LOG_GLYPH.get(level, "")
            extra = self._log_semantic_tag(msg)
            tags = (level, extra) if extra else (level,)
            self.log_text.insert("end", f"[{ts}] ", "ts")
            if not q:
                # ONE insert for glyph+message: the old path emitted
                # two Tcl calls per line (3 with the timestamp) — a
                # 2500-line filter re-render paid ~2500 extra round
                # trips for no visual difference.
                self.log_text.insert("end", f"{glyph or ''}{msg}\n", tags)
                continue
            if glyph:
                self.log_text.insert("end", glyph, tags)
            low = str(msg).lower()
            # some Unicode lowercases to a DIFFERENT length ('İ' → 'i̇'):
            # slicing msg with positions found in low would corrupt the
            # display — fall back to unhighlighted in that case
            if len(low) != len(msg):
                self.log_text.insert("end", f"{msg}\n", tags)
                continue
            start = 0
            first = True
            while True:
                i = low.find(q, start)
                if i < 0:
                    self.log_text.insert("end", msg[start:] + "\n", tags)
                    break
                if i > start:
                    self.log_text.insert("end", msg[start:i], tags)
                # the FIRST hit in a line carries the highlight; every
                # occurrence is matched by the filter anyway — highlighting
                # all of them made dense lines unreadable
                self.log_text.insert("end", msg[i:i + len(q)],
                                     ("hit",) if first else tags)
                first = False
                start = i + len(q)

    def _update_log_count(self):
        try:
            # 'Everything' + no search: visible == total — skip the
            # full-history scan (up to log_buffer entries × lower()+find
            # per pump tick; the common view paid it 4×/s for nothing)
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
                    self.cfg.port, excluded=getattr(self.cfg, "excluded", None))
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

    def _status_proxy_click(self):
        """Status-bar proxy segment: same action as the Start/Stop button.

        Uses the SAME handlers (start_proxy / stop_proxy) so the status
        bar can never drift into a second, half-implemented start path.
        Best effort: a headless/duck-typed App without them does nothing."""
        try:
            if getattr(self, "running", False):
                self.stop_proxy()
            elif not getattr(self, "_starting", False):
                self.start_proxy()
        except Exception as exc:       # noqa: BLE001 - a click must not crash
            try:
                self.log.error("Status-bar start/stop failed: "
                               f"{type(exc).__name__}: {exc}")
            except Exception:          # noqa: BLE001
                pass

    def _status_state_text(self):
        """(text, colour) for the proxy segment of the status bar.

        Never lies: "stopped" when nothing listens, "starting..." while a
        Start is in flight, and the LIVE port when running (a bind
        fallback moves it away from the configured number)."""
        port = getattr(self, "_live_port", None) or self.cfg.port
        proxy = getattr(self, "proxy", None)
        if proxy is not None and getattr(proxy, "running", False):
            return (f"● Proxy: on 127.0.0.1:{port}", OK)
        if getattr(self, "running", False):
            return (f"● Proxy: starting…", WARN)
        if getattr(self, "_starting", False):
            return ("○ Proxy: starting…", WARN)
        return (f"○ Proxy: stopped", MUTED)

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
                or App._animating(self)):
            return              # defer: a pack here would re-layout the bar
        try:
            if want_on:
                lbl.pack(side="left", padx=(14, 0))
            else:
                lbl.pack_forget()
            self._status_traffic_on = want_on
        except (tk.TclError, AttributeError):
            pass

    def _statusbar_tick(self):
        """Refresh the status bar (cheap, 1.5 s).

        Reads Log.counts() and Stats.totals() (locked integers), not the
        log buffer: a long session can hold thousands of lines and this
        must never scan them. Only CHANGED text touches the labels."""
        try:
            warn, err = self.log.counts()
        except (AttributeError, OSError):
            warn, err = 0, 0
        try:
            _tot, active, up, down = self.stats.totals()[:4]
        except (AttributeError, OSError, TypeError, ValueError):
            active = up = down = 0
        _st_text, _st_color = self._status_state_text()
        _tr_text = (f"{active:,} open · ↑{self._fmt_bytes(up)} "
                    f"↓{self._fmt_bytes(down)}")
        self._pending_status_traffic = _tr_text
        _visible = self._status_visible()
        if not _visible:
            # HIDDEN/minimized: the counters cannot be seen, so do not touch
            # the labels (a configure on an unmapped bar still costs a Tk
            # round-trip); the next visible tick applies the whole state.
            self._status_last = None
        elif (warn, err, _tr_text, _st_text) != getattr(self, "_status_last",
                                                     None):
            self._status_last = (warn, err, _tr_text, _st_text)
            try:
                self.proxy_stat.configure(text=_st_text, fg=_st_color)
                self.warn_stat.configure(
                    text=f"Warnings {warn}",
                    fg=WARN if warn else MUTED)
                self.err_stat.configure(
                    text=f"Errors {err}",
                    fg=ERR if err else MUTED)
            except (tk.TclError, AttributeError):
                pass
        if _visible:
            self._status_traffic(_tr_text)
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        try:
            self.root.after(1500, self._statusbar_tick)
        except (tk.TclError, RuntimeError):
            return

    @staticmethod
    def _statusbar_reflow(self):
        """Re-apply the deferred traffic-segment state on a quiet moment.

        Called from the idle repaint paths (resize/move settle, present,
        post-animation) instead of running inside them: packing a widget
        mid-gesture is exactly the re-layout that made the bar stutter.
        Static so duck-typed test Apps (no status bar) can call it via the
        class without an AttributeError."""
        if getattr(self, "_closing", None) and self._closing.is_set():
            return
        reflow = getattr(self, "_status_traffic", None)
        text = getattr(self, "_pending_status_traffic", None)
        if text is None or reflow is None:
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

    def _open_data_folder(self):
        """Reveal the per-user data root (settings/logs/keystore).

        The folder is ordinary per-user data under %LOCALAPPDATA%: the
        user can read and back it up without admin. Encrypted files stay
        encrypted; this only opens the location."""
        try:
            os.makedirs(_APP_DIR, exist_ok=True)
            subprocess.Popen(["explorer", os.fspath(_APP_DIR)])
            self.log.info(f"Opened the HookIP data folder: {_APP_DIR}")
        except OSError as exc:
            self.log.error(f"Could not open the data folder: {exc}")

    def _open_log_folder(self):
        path = self._log_dir
        try:
            os.makedirs(path, exist_ok=True)
            subprocess.Popen(["explorer", os.fspath(path)])
            self.log.info(f"Opened the logs folder: {path}")
        except OSError as exc:
            self.log.error(f"Could not open the logs folder: {exc}")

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
            self._log_pump_after = self.root.after(delay, self._pump_log)
        except (tk.TclError, RuntimeError):
            pass

    def _pump_log(self):
        self._log_pump_after = None
        _pump_t0 = time.perf_counter()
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
                self._schedule_log_pump(250)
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
                if new_entries:
                    try:
                        _set_state(self.log_text, "normal")
                        # decide BEFORE inserting — insertion itself shifts
                        # the view. Keep the pre-insertion yview so the follow/
                        # jump-latest branch below does not read it again.
                        _yv_pre = self.log_text.yview()
                        at_bottom = _yv_pre[1] >= 0.98
                        self._render_log_entries(new_entries)
                        _set_state(self.log_text, "disabled")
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
                # COUNT THROTTLE: once a second, not once per tick.
                if (time.monotonic()
                        - getattr(self, "_log_count_at", 0.0)) >= 1.0:
                    self._log_count_at = time.monotonic()
                    self._update_log_count()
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
            _pump_ms = (time.perf_counter() - _pump_t0) * 1000.0
            self._perf_slow("Activity log render", _pump_ms)
            if _pump_ms > 45.0:
                # a busy Everything view: back off the cadence and keep a
                # smaller on-screen window for the next few seconds. The
                # full history/file is untouched.
                self._log_slow_until = time.monotonic() + 8.0
                self._log_fallback_until = time.monotonic() + 10.0
            _delay = 60 if getattr(self, "_log_pending", None) else 250
            if time.monotonic() < getattr(self, "_log_slow_until", 0.0):
                _delay = 450
            if App._log_pressure(self):
                _delay = max(_delay, 600)
            self.root.after(_delay, self._pump_log)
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

    def _copy_log(self):
        _t = time.perf_counter()
        text = self._log_report_text(min_rank=0)
        self._perf_slow("Copy-all text build",
                        (time.perf_counter() - _t) * 1000.0)
        self._copy_text_ui(text, "Log copied to clipboard.")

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
            _filtered = ""
            if _fd:
                _filtered = ("\nFiltering DNS detected: "
                             + ", ".join(str(x) for x in _fd[:3])
                             + " (Cisco Umbrella/OpenDNS). Secure DNS "
                             "bypasses it; if DoH is blocked, a blocked "
                             "site will look refused. Exclude that site to "
                             "go direct.")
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
        cpu, ram = self._process_resource_use()
        if cpu is None or ram is None:
            return
        _now = time.monotonic()
        if _now - getattr(self, "_tune_at", 0.0) < App._TUNE_EVERY:
            return
        self._tune_at = _now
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

    def _ui_heartbeat(self):
        """Main-thread beat for the stall watchdog (cheap: two writes)."""
        self._ui_beat = time.monotonic()
        try:
            self.root.after(250, self._ui_heartbeat)
        except (tk.TclError, RuntimeError):
            pass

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
            raw = now - getattr(self, "_ui_beat", now)
            if raw < 1.0:
                if getattr(self, "_ui_stall", False):
                    self._ui_stall = False
                    try:
                        self.log.debug(
                            f"UI thread responsive again after "	
                            f"~{raw + 0.5:.1f} s")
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
                while frame is not None and len(chain) < 8:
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
            # the first ticks (it fired 5×/s into the log on a fresh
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
                # tick (a registry read is ~µs) and warn throttled.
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
                        if not st["doh_enabled"]:
                            txt, color = "Secure DNS: off (plain DNS)", MUTED
                        elif st["degraded"]:
                            txt = ("Secure DNS: DoH unreachable — plaintext DNS "
                                   f"serving ({st['plaintext_fallbacks']} lookup(s))")
                            color = WARN
                        else:
                            txt, color = "Secure DNS: DoH active", OK
                        if st["bypassed"]:
                            txt += f" · {st['bypassed']} domain(s) on plain DNS"
                        if st["tamper_events"]:
                            txt += (f" · {st['tamper_events']} tamper "
                                    "alert(s)")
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
                if _frame_ms > 60.0:
                    self._dash_slow_until = _now_t + 10.0
                if _now_t < getattr(self, "_dash_slow_until", 0.0):
                    interval = p.idle_dash_interval_ms
            else:
                interval = p.idle_dash_interval_ms
            self._dash_schedule(interval)
        except (tk.TclError, RuntimeError):
            self._dash_schedule(500)

    def _draw_spark(self):
        samples = self.stats.snapshot_samples()[-180:]
        # SKIP IDENTICAL FRAMES: the spark used to delete+redraw the whole
        # canvas every tick even when NOTHING flowed (idle-but-running
        # appends (0, 0) samples — the picture never changes). Two full
        # canvas repaints per second on the UI thread bought nothing;
        # when the tail sample, sample count and peak are all unchanged
        # the drawn frame would be identical — leave the canvas alone.
        peak_now = max((max(u, d) for u, d in samples), default=1.0) or 1.0
        # Hash only NON-ZERO samples, and only the LAST 60 of them: a
        # running app appends (0,0) every second between bursts, so the
        # old whole-ring hash changed on every tick (a full canvas redraw
        # ~2x/s while visually identical). 60 s of history still catches
        # any curve change; older identical-looking data costs nothing.
        _activity = tuple((u, d) for (u, d) in samples[-60:] if u or d)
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
        if (_now - getattr(self, "_last_spark_t", 0.0) < 0.7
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
            self.spark.create_text(
                max(10, w // 2), max(12, h // 2),
                text="stopped — live traffic appears here",
                fill=MUTED, font=("Segoe UI", 9),
                width=max(20, w - 24), justify="center",
                anchor="center")
            return
        if len(samples) < 2 or h <= 14:
            return
        peak = peak_now
        step = w / max(1, len(samples) - 1)
        # faint baseline + midline: two lines/tick, no layout cost, but
        # the graph is readable at a glance instead of floating strokes
        self.spark.create_line(4, h - 4, w + 4, h - 4, fill="#1f2633")
        if h > 44:
            self.spark.create_line(4, h / 2, w + 4, h / 2,
                                   fill="#171d28", dash=(2, 6))

        def line(idx, color):
            pts = []
            for i, (u, d) in enumerate(samples):
                v = u if idx == 0 else d
                y = h - 4 - (v / peak) * (h - 10)
                pts.append(4 + i * step)
                pts.append(max(2, y))
            if len(pts) >= 4:
                self.spark.create_line(*pts, fill=color, width=1.6, smooth=True)

        line(0, ACCENT)     # up
        line(1, OK)         # down
        # endpoint dots: the newest sample gets a clear "now" marker
        _last_x = 4 + (len(samples) - 1) * step
        for _idx, _color in ((0, ACCENT), (1, OK)):
            _v = samples[-1][_idx]
            _y = max(2, h - 4 - (_v / peak) * (h - 10))
            self.spark.create_oval(_last_x - 2.5, _y - 2.5,
                                   _last_x + 2.5, _y + 2.5,
                                   fill=_color, outline="")
        # live rate right now (last sample)
        if samples:
            u_now, d_now = samples[-1]
            self.spark.create_text(
                10, 12, anchor="w",
                text=f"now ↓{self._fmt_bytes(d_now)}/s  ↑{self._fmt_bytes(u_now)}/s",
                fill=FG, font=("Segoe UI", 8))
        self.spark.create_text(w - 10, 12, anchor="e",
                               text=f"peak {self._fmt_bytes(peak)}/s",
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
        # undefined behaviour and has crashed interpreters). Lazy Settings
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
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                        s.bind(("127.0.0.1", port))
                        note = (f" — differs from the running proxy on "
                                f"{self.cfg.port} (press ⏹ Stop, then ▶ Start "
                                "to switch)" if self.running else "")
                        self._diag_result("Port availability", "OK",
                                          f"{port} is free{note}", "ok")
                    except OSError as exc:
                        if getattr(exc, "winerror", None) == 10013:
                            self._diag_result(
                                "Port availability", "FAIL",
                                f"{port} is blocked by Windows (reserved port "
                                "range — Hyper-V/WSL/Docker reserve large "
                                "blocks); Start would refuse it", "fail")
                        else:
                            self._diag_result("Port availability", "WARN",
                                              f"{port} is already in use — Start "
                                              f"would refuse it ({exc})", "warn")
                    finally:
                        s.close()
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
        _bad = [p for p in pats if self._unusable_in_pac(p)]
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
            self._diag_result("Shutdown / sleep safety", "OK",
                              "session-end + power watcher running — logoff, "
                              "reboot, shutdown and laptop-lid sleep restore "
                              "the proxy", "ok")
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
            if _nativeparser.available():
                _nat_detail = ("C++ accelerator loaded · "
                               + os.path.basename(_nativeparser.path()))
                _nat_reason = _nativeparser.last_reason()
                if _nat_reason:
                    _nat_detail += " · last fallback: " + _nat_reason
                self._diag_result("Native parser", "OK",
                                  _nat_detail, "ok")
            else:
                self._diag_result(
                    "Native parser", "Python fallback",
                    "HookIPNative.dll not built/packaged for this run — "
                    "the pure-Python parser is active", "info")
        except Exception as _nat_exc:   # noqa: BLE001 — diagnostic only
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
            "WinHTTP apps, UWP/Store apps cut off by loopback isolation "
            "(needs admin), or apps that use their own proxy/DNS, QUIC/UDP "
            "or a VPN. CLI tools need Settings → 'Route CLI tools'.")
        try:
            from .perf import profile
            self._diag_result("Performance profile", "info", profile().describe())
        except Exception:
            pass
        # UWP/Store loopback isolation: THE documented cause of
        # 'Microsoft apps refuse to connect' through a local proxy.
        try:
            out = subprocess.run(
                ["checknetisolation", "LoopbackExempt", "-s"],
                capture_output=True, text=True, timeout=8,
                creationflags=0x08000000)  # CREATE_NO_WINDOW
            names = [ln.split(":", 1)[1].strip()
                     for ln in (out.stdout or "").splitlines()
                     if ln.strip().startswith("Name:")]
            self._diag_result(
                "UWP/Store apps", "info",
                f"{len(names)} packaged app(s) currently exempted from "
                "Windows network isolation (" + ", ".join(names[:3])
                + (f" +{len(names) - 3} more" if len(names) > 3 else "")
                + "). Packaged apps (Microsoft Store, Mail, OneDrive, "
                "isolation. Packaged apps (Microsoft Store, Mail, OneDrive, "
                "some Teams installs) are BLOCKED by Windows from "
                "connecting to loopback addresses — they refuse to connect "
                "through any local proxy, including HookIP. If one of them "
                "fails while everything else works, exempt it (one-time, "
                "elevated PowerShell): CheckNetIsolation LoopbackExempt -a "
                "-n=<PackageFamilyName> — the app's family name is in its "
                "Store 'app capabilities' or via Get-AppxPackage.",
                "info")
        except Exception: # noqa: BLE001 — diagnostics only
            self._diag_result(
                "UWP/Store apps", "info",
                "Packaged apps (Store, Mail, OneDrive) are BLOCKED by "
                "Windows from connecting to loopback addresses — they "
                "refuse to connect through any local proxy. If one of "
                "them fails while everything else works, exempt it "
                "(one-time, elevated PowerShell): CheckNetIsolation "
                "LoopbackExempt -a -n=<PackageFamilyName>",
                "info")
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
                ours = {n: v for n, v in env.items()
                        if winproxy._is_our_env_value(
                            n, v, port=self.cfg.port,
                            recorded=winproxy._env_record())}
                foreign = {n: v for n, v in env.items() if n not in ours}
                parts = []
                if ours:
                    parts.append("HookIP's CLI routing active: "
                                 + ", ".join(sorted(ours)))
                if foreign:
                    parts.append("set by something else: "
                                 + ", ".join(f"{n}={v}" for n, v
                                             in sorted(foreign.items())))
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
        # stale-proxy detection: registry points at HookIP while we're off
        if not self.running and winproxy._is_ours(cur, self.cfg.port, self.pac_token):
            port_s = f"127.0.0.1:{self.cfg.port}"
            stale = (winproxy.has_backup() or
                     port_s in str(cur.get("ProxyServer") or "") or
                     port_s in str(cur.get("AutoConfigURL") or ""))
            if stale:
                self._diag_result("Stale proxy detected", "WARN",
                                  "Windows still routes traffic through a HookIP "
                                  "port nobody is listening on — press '↺ Restore "
                                  "internet' to fix", "warn")
        self._diag_result("Crash protection",
                          "active" if self.watchdog.alive() else "inactive",
                          (f"{self.watchdog.watchers()} watchdog process(es) · "
                           "heartbeat monitored") if self.watchdog.alive() else "",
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
                det = info.get("hookip_detections", "0")
                self._diag_result("Windows Defender", "info",
                                  f"enabled · definitions {info.get('sig', '?')} "
                                  f"(updated {info.get('updated', '?')}) · "
                                  f"{det} past HookIP detection(s)")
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
                via = "" if used_ip == ip else f" via alternate IP {used_ip}"
                if _up:
                    via += " via upstream"
                try:
                    resp = conn.request(host, query)
                    rcode, answers = dnsmsg.parse_response(resp)
                    ips = dnsmsg.extract_ips(answers, 1)
                    dt = time.time() - t0
                    if rcode == 0 and ips:
                        ok_count += 1
                        # surface the SNI mode from the CONNECTION's own
                        # flag (the previous getattr(conn, ..., True)
                        # defaulted to 'SNI-less' even when the attribute
                        # was missing — it could lie)
                        sni = ("SNI-less" if getattr(conn, "validate_by_ip",
                                                    True) else "SNI sent")
                        self._diag_result(name, "OK",
                                          f"{dt:.2f}s · {sni}{via} · A records: {', '.join(ips[:2])}",
                                          "ok")
                    else:
                        self._diag_result(name, "WARN",
                                          f"{dt:.2f}s{via} · rcode={rcode}", "warn")
                finally:
                    conn.close()
            except Exception as exc:  # noqa: BLE001
                detail = (f"{time.time()-t0:.2f}s · {type(exc).__name__}: {exc}")
                if isinstance(exc, ssl.SSLCertVerificationError):
                    # the wild report showed exactly this row with no hint:
                    # a managed/AV-trimmed certificate store missing the
                    # root makes the resolver FAIL here while the OTHERS
                    # keep serving — say what it means instead of a bare
                    # exception string
                    detail += (" — this machine's certificate store is "
                               "missing the root that resolver's chain "
                               "needs (a managed or antivirus-trimmed "
                               "store is the usual cause); the other "
                               "resolvers keep serving")
                self._diag_result(name, "FAIL", detail, "fail")
        tag = ("ok" if ok_count == len(RESOLVERS)
               else ("warn" if ok_count else "fail"))
        self._diag_result("DNS summary", f"{ok_count}/{len(RESOLVERS)} reachable", "", tag)
        # per-domain secure-DNS bypass visibility: domains where secure DNS
        # could not answer and the resolver now goes straight to plaintext
        proxy = self.proxy
        res = getattr(proxy, "resolver", None) if proxy else None
        self._diag_doh_bypass(res)

    def _diag_doh_bypass(self, res):
        """Which domains are currently force-ignored for secure DNS —
        silent filtering is a bug, so the report names them."""
        if res is None:
            self._diag_result("DoH bypassed domains", "skipped",
                              "start the proxy first", "info")
            return
        items = res.doh_bypass_snapshot()
        if items:
            shown = ", ".join(h for h, _r in items[:3])
            self._diag_result(
                "DoH bypassed domains", "WARN",
                f"{len(items)} force-ignored (secure DNS had no answer, "
                f"plaintext DNS did): {shown}", "warn")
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
            path = diagbundle.build_bundle(
                self.log, self.cfg,
                os.path.join(os.path.dirname(self._log_dir), "reports"))
            diagbundle.prune_bundles(
                os.path.join(os.path.dirname(self._log_dir), "reports"))
            if path:
                self.log.ok("Diagnostic bundle written (redacted "
                            f"INFO+): {path}")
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

    def _handle_suspend(self):
        """PBT_APMSUSPEND: the laptop lid is closing / the machine is going
        to sleep. Restore the system proxy NOW and leave HookIP stopped —
        otherwise Windows points at a frozen local listener until the
        resume drift check catches up (the reported 'no internet after
        closing the lid'). Runs on the Tk main thread."""
        if getattr(self, "_close_done", False):
            return
        if not getattr(self, "running", False):
            return
        try:
            self.log.info("Sleep / lid close detected — restoring the "
                          "system proxy before suspend…")
        except Exception:
            pass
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

    def _handle_resume(self):
        """PBT_APMRESUMEAUTOMATIC/SUSPEND: only report when this sleep
        actually restored an engaged proxy; a machine that was already
        stopped does not need a resume lecture.

        COMBINED WAKE-UP RECOVERY: a resume also invalidates what the app
        learned about the old network (DoH pool keep-alives, stale CDN IPs,
        DPI/strategy memory) exactly like a network change — the old
        handler only printed a line, so the first lookups after a long
        sleep paid for dead pooled TLS sessions and a stale DNS answer.
        """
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

    def _on_close_request(self):
        """X button: hide to tray when tray mode is on — the proxy keeps
        running and the tray icon is the way back. Real exit lives in the
        tray menu (or on the X when tray is disabled)."""
        try:
            if self.tray.available and self._tray_pref():
                self.root.withdraw()
                self.log.info("Hidden to tray — right-click the tray icon "
                              "to restore, start/stop the proxy, or exit.")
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
                self.cfg.win_geometry = self.root.winfo_geometry()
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
    if mutex is False:
        mutex = None
    elif mutex is None:
        # RELAUNCH FROM THE TRAY IS A SILENT 'SHOW ME': clicking the same
        # exe while HookIP is already live means 'bring the window up', not
        # 'tell me it is already running'. Signal the live instance and exit
        # WITHOUT any dialog - an info box covered the just-raised window,
        # and a warning path stranded a second process when the event was
        # briefly unavailable. A failed signal just exits; the tray icon is
        # still one click away.
        winproxy.notify_running_instance()
        return
        root = tk.Tk()
        root.withdraw()
        messagebox.showwarning(
            APP_NAME,
            f"{APP_NAME} is already running.\n"
            f"Close the other instance before starting a new one.")
        root.destroy()
        return
    root = tk.Tk()
    try:
        App(root)
        root.mainloop()
    except Exception:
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
