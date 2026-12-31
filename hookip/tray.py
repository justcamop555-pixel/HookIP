"""System tray icon for HookIP — pure ctypes, no third-party deps.

Runs a tiny hidden Win32 window in its own thread that owns the tray icon.
Mouse events are pushed onto a queue; the tkinter main thread drains it
(tkinter is not thread-safe, so the tray thread never touches Tk directly).
"""
import ctypes
import os
import queue
import sys
import threading
import time
from ctypes import wintypes
from typing import Any

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

# --- Shell_NotifyIconW ------------------------------------------------------
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 0x01, 0x02, 0x04

WM_APP_TRAY = 0x8000 + 0x4B1          # our callback message id
WM_APP_SHUTDOWN = 0x8000 + 0x4B2      # clean tray-window shutdown
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
WM_LBUTTONUP = 0x0202
WM_DESTROY = 0x0002
WM_NULL = 0x0000

# native popup menu (the dismissal fix lives in _show_menu)
TPM_RIGHTBUTTON = 0x0002
TPM_BOTTOMALIGN = 0x0020
TPM_RETURNCMD = 0x0100
MF_STRING, MF_GRAYED, MF_SEPARATOR = 0x0000, 0x0001, 0x0800
MENU_SHOW, MENU_TOGGLE, MENU_EXIT = 1, 2, 3
MENU_UPDATE = 4                       # 'Check for updates' from the tray
MENU_RESTORE = 5                      # Restore internet (crash rescue)
_TRAY_SEQ = 0                         # process-wide: class names never repeat


def _menu_event(cmd_id):
    """TrackPopupMenuEx (TPM_RETURNCMD) id -> event name for the pump."""
    return {MENU_SHOW: "show", MENU_TOGGLE: "toggle", MENU_EXIT: "exit",
            MENU_UPDATE: "update", MENU_RESTORE: "restore"}.get(cmd_id)

_POSTMESSAGE = _user32.PostMessageW
_POSTMESSAGE.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                         wintypes.LPARAM]
_POSTMESSAGE.restype = wintypes.BOOL


def _wake_tray(tray):
    """Wake the Tk thread so it drains a tray event NOW.

    The tray thread never touches Tk; the app's wake hook posts one
    WM_NULL to the Tk window's cached HWND (pure Win32). Best effort: a
    tray with no wake hook, or a closed window, still gets the event on
    the next _pump_tick (<= 500 ms while stopped)."""
    try:
        wake = getattr(tray, "_wake", None)
        if callable(wake):
            wake()
    except Exception:      # noqa: BLE001 - a wake is an optimisation only
        pass


_user32.CreatePopupMenu.restype = wintypes.HMENU
_user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT,
                                ctypes.c_size_t, wintypes.LPCWSTR]
_user32.TrackPopupMenuEx.argtypes = [wintypes.HMENU, wintypes.UINT,
                                     wintypes.INT, wintypes.INT,
                                     wintypes.HWND, wintypes.LPVOID]
_user32.TrackPopupMenuEx.restype = wintypes.BOOL   # with TPM_RETURNCMD:
                                                   # actually the cmd id


class NOTIFYICONDATAW(ctypes.Structure):
    # V2 layout (no GUID/balloon-icon tail): maximally compatible, cbSize is
    # set to this struct's size so old and new shells both accept it.
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
    ]


_shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
_shell32.Shell_NotifyIconW.restype = wintypes.BOOL
_user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
_user32.DefWindowProcW.restype = ctypes.c_longlong

WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_longlong, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HCURSOR),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


def _load_app_icon():
    """hIcon for the tray: the packaged exe's own icon resource, or the
    project's hookip.ico when running from source."""
    # ONLY a frozen exe embeds HookIP's icon. In a source run sys.executable
    # is python.exe, so ExtractIconExW happily returned PYTHON's icon for
    # the HookIP tray; source runs use the project .ico below instead.
    if getattr(sys, "frozen", False):
        try:
            _shell32.ExtractIconExW.restype = wintypes.UINT
            _shell32.ExtractIconExW.argtypes = [wintypes.LPCWSTR, ctypes.c_int,
                                                ctypes.POINTER(wintypes.HICON),
                                                ctypes.POINTER(wintypes.HICON), wintypes.UINT]
            big = wintypes.HICON()
            if _shell32.ExtractIconExW(sys.executable, 0, None, ctypes.byref(big), 1) and big.value:
                return big.value
        except Exception:
            pass
    try:
        proj = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        paths = [os.path.join(proj, "assets", "hookip.ico"),
                 os.path.join(proj, "hookip.ico"),          # legacy layout
                 os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "hookip.ico")]
        if getattr(sys, "frozen", False):
            # PyInstaller sets _MEIPASS on frozen runs; getattr so static
            # analysis (and a hypothetical frozen build without it) is safe
            meipass = getattr(sys, "_MEIPASS", "")
            if meipass:
                paths.insert(0, os.path.join(meipass, "hookip.ico"))
                paths.insert(0, os.path.join(meipass, "assets", "hookip.ico"))
        for p in paths:
            IMAGE_ICON, LR_LOADFROMFILE = 1, 0x0010
            _user32.LoadImageW.restype = wintypes.HANDLE
            h = _user32.LoadImageW(None, p, IMAGE_ICON, 0, 0,
                                   LR_LOADFROMFILE | 0x00000040)  # LR_DEFAULTSIZE
            if h:
                return h
    except Exception:
        pass
    # NEVER return None to NIM_ADD: without NIF_ICON the shell can create a
    # tray slot with no visible image (the "tray icon does not show" report
    # on a machine whose ico/exe resource could not be loaded). A generic
    # system icon is worse than HookIP's but better than an invisible tray.
    try:
        _user32.LoadIconW.restype = wintypes.HICON
        _user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
        fallback = _user32.LoadIconW(None, ctypes.c_void_p(32512))  # IDI_APPLICATION
        if fallback:
            return fallback
    except Exception:
        pass
    return None


class TrayIcon:
    """Owns the tray icon. Events are delivered on self.events:
       ("show",), ("toggle",), ("exit",)  — all raised from the Tk side.

    The context menu is NATIVE (Win32 TrackPopupMenuEx on the tray's own
    message window), NOT a Tk tk_popup: a popup shown while NO window of
    our process owns the foreground is never told about outside clicks
    and stays stuck on screen until the user clicks one of its items —
    the classic tray-menu bug. SetForegroundWindow before tracking + a
    posted WM_NULL after (Raymond Chen's fix) makes it dismiss on the
    first outside click, every time."""

    def __init__(self, title, wake=None):
        self.events = queue.Queue()
        self._title = title[:127]
        self._hicon = _load_app_icon()
        self._hwnd = None
        self._thread: Any = None   # Thread (or a duck-typed fake in tests)
        self._ready = threading.Event()
        self._visible = False
        self._failed = False
        self._menu_running = False    # proxy running (menu label only)
        self._menu_starting = False   # two-phase Start in progress
        # the app's wake hook (posts WM_NULL to its hidden wake window):
        # a tray click must not wait for the next pump tick to be seen
        self._wake = wake
        self._class_name = ""         # registered class, freed at shutdown
        self._stop_requested = False  # stop() called: start() must not revive
        self._retry_active = False    # one background re-add retry at a time
        self._retry_lock = threading.Lock()

    # -- public ------------------------------------------------------------
    def start(self):
        # ONE LIVE TRAY THREAD PER INSTANCE. A second start() while the
        # thread is alive is a no-op; after stop() a fresh thread (and a
        # fresh window, icon and class) is created. The old guard only
        # looked at `self._thread`, which stop() never cleared - a
        # restarted TrayIcon answered every start() with a dead thread and
        # a dead window.
        if self._stop_requested:
            return
        th = self._thread
        if th is not None and getattr(th, "is_alive", lambda: False)():
            return
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, name="hookip-tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3)

    def stop(self):
        # remember the request even when no thread is alive yet (a
        # start()/stop() race must not leave a hidden icon behind)
        self._stop_requested = True
        try:
            if self._hwnd:
                # break an OPEN TRACK POPUP first: TrackPopupMenuEx runs a
                # MODAL loop inside the wndproc, so with the menu on
                # screen GetMessageW never runs, WM_APP_SHUTDOWN waits,
                # and stop() used to time out — leaving a ghost icon + a
                # killed thread. WM_CANCELMODE ends the menu tracking.
                _user32.PostMessageW(self._hwnd, 0x001F, 0, 0)  # WM_CANCELMODE
                # a proper shutdown request: the wndproc calls
                # DestroyWindow, which DELIVERS WM_DESTROY through the
                # message loop (posting WM_DESTROY directly would skip
                # the destroy bookkeeping and leak the window)
                _user32.PostMessageW(self._hwnd, WM_APP_SHUTDOWN, 0, 0)
        except Exception:
            pass
        # WAIT for the tray thread: a process that exits before the
        # thread processed WM_DESTROY never runs NIM_DELETE — a GHOST
        # icon stays in the tray until the next hover
        th = self._thread
        if th is not None and hasattr(th, "join"):
            try:
                th.join(1.0)
            except RuntimeError:
                pass                    # join from the thread itself
        # THE ICON HANDLE IS OURS TO FREE: _load_app_icon() LoadImageW'd /
        # ExtractIconExW'd it for the Shell_NotifyIconW calls and nothing
        # ever destroyed it - one leaked HICON per TrayIcon. DestroyIcon
        # after the message loop has ended and the icon was removed.
        alive = th is not None and getattr(th, "is_alive", lambda: False)()
        hicon = self._hicon
        if hicon and not alive:
            self._hicon = None
            try:
                _user32.DestroyIcon.argtypes = [wintypes.HICON]
                _user32.DestroyIcon.restype = wintypes.BOOL
                _user32.DestroyIcon(hicon)
            except Exception:      # noqa: BLE001 - exit path
                pass
        if not alive:
            # the thread is gone but the hidden window may still exist (the
            # loop ended without WM_DESTROY, e.g. a stomped hwnd): destroy it
            # here, and forget the class so the next start() gets a clean
            # window. A thread still alive keeps its window: it is the one
            # that owns the class.
            hwnd, self._hwnd = self._hwnd, None
            if hwnd:
                try:
                    _user32.DestroyWindow.argtypes = [wintypes.HWND]
                    _user32.DestroyWindow.restype = wintypes.BOOL
                    _user32.DestroyWindow(hwnd)
                except Exception:      # noqa: BLE001 - exit path
                    pass
            self._class_name = ""

    def _after_add(self, ok):
        """Record an add attempt: _visible only on success, and a FAILED
        add marks the tray unavailable — the old code left _failed False,
        so 'hide to tray on X' withdrew the window while NO icon existed
        to bring it back. A LATER successful add (the TaskbarCreated
        recovery) clears the failed mark again."""
        self._visible = bool(ok)
        if not ok:
            self._failed = True
        elif self._failed:
            self._failed = False       # TaskbarCreated recovery

    _READD_RETRIES = 6
    _READD_DELAY = 1.5 # s between attempts; explorer finishing startup

    def _start_readd_retry(self):
        """Start ONE bounded background retry after an add failure.

        A failed FIRST add (logon launch before the shell's tray is ready)
        and a failed TaskbarCreated re-add both use this. Without it a
        single failed NIM_ADD left the icon missing for the whole session:
        TaskbarCreated had already been broadcast before HookIP started."""
        with self._retry_lock:
            if self._retry_active or self._stop_requested:
                return
            self._retry_active = True
        def _run():
            try:
                self._retry_readd()
            finally:
                with self._retry_lock:
                    self._retry_active = False
        try:
            threading.Thread(target=_run, name="hookip-tray-readd",
                             daemon=True).start()
        except Exception:
            with self._retry_lock:
                self._retry_active = False

    def _readd(self):
        """Restore the icon, tolerating 'already exists'.

        Shell_NotifyIcon(NIM_ADD) returns FALSE when the same hWnd/uID is
        already in the tray (measured on Windows 11). A duplicate
        TaskbarCreated broadcast, or a transient NIM_MODIFY failure while
        the icon is still alive, therefore used to mark a WORKING icon as
        failed/unavailable: the app then refused to hide to tray and
        stopped updating the tooltip. Try NIM_MODIFY when NIM_ADD says no;
        that only succeeds when the shell really still knows the icon."""
        if self._add():
            self._after_add(True)
            return True
        if self._modify():
            self._after_add(True)
            return True
        self._after_add(False)
        return False

    def _retry_readd(self):
        """Bounded background retry after a failed add/re-add.
        Runs OFF the tray thread (Shell_NotifyIconW is thread-agnostic);
        every attempt records the same _after_add bookkeeping so a failed
        retry keeps the tray honestly marked unavailable, and a successful
        one clears the failed mark like the broadcast path does."""
        for _ in range(self._READD_RETRIES):
            time.sleep(self._READD_DELAY)
            if self._stop_requested:
                # stop() ran while a TaskbarCreated retry was sleeping: an
                # add here would re-create the icon after its window was
                # destroyed - a ghost icon no click could reach
                return
            try:
                if self._readd():
                    return
            except Exception:
                self._failed = True
        # still no icon — _failed stays set (available() is honest)

    def set_menu_state(self, running, starting=False):
        """Reflect the proxy state in the next popup's Start/Stop label.
        starting=True grays the item out: the two-phase Start is already
        in flight and a click would be silently ignored — a menu that
        still says '▶ Start proxy' while the start is running invites
        exactly that dead click. Plain bool assignment — safe from any
        thread."""
        self._menu_running = bool(running)
        self._menu_starting = bool(starting)

    def set_tip(self, tip):
        self._title = tip[:127]
        if not self._visible:
            # a failed initial add exhausted its first retry window (slow
            # logon / explorer restart): a state change is a cheap cue to
            # try again. Only once the tray thread is really up (ready)
            # and still owns a window; stop() or another retry suppresses it.
            if (self._ready.is_set() and self._hwnd
                    and not self._stop_requested):
                self._start_readd_retry()
            return
        if not self._modify():
            # NIM_MODIFY failed: the icon vanished under us (explorer
            # restarted between add and modify) while _visible still said
            # True — every later tip update would silently fail forever.
            # Re-add now; _readd also recognises an icon that still exists,
            # and schedules a bounded retry when the shell is momentarily
            # busy instead of condemning a live icon forever.
            if not self._readd() and not self._stop_requested:
                self._start_readd_retry()

    @property
    def available(self):
        # a stopped tray has no icon to bring the window back: reporting
        # True (the old answer: _ready stays set and _failed stays False
        # after stop()) would let the X button withdraw the window with no
        # way to restore it
        if self._stop_requested:
            return False
        th = self._thread
        if th is not None and not getattr(th, "is_alive", lambda: True)():
            return False
        return self._ready.is_set() and not self._failed

    # -- internals -----------------------------------------------------------
    def _run(self):
        """Tray thread: hidden window + message loop."""
        try:
            def wnd_proc(hwnd, msg, wparam, lparam):
                # an exception escaping a ctypes WNDPROC callback kills
                # the process — the tray must survive ANY surprise
                try:
                    return _wndproc_inner(hwnd, msg, wparam, lparam)
                except Exception:
                    return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            def _wndproc_inner(hwnd, msg, wparam, lparam):
                if msg == WM_APP_TRAY:
                    if lparam in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                        self.events.put(("show",))
                        _wake_tray(self)
                    elif lparam == WM_RBUTTONUP:
                        self._show_menu(hwnd)
                    return 0
                if msg == taskbar_created:
                    # taskbar came back — re-add the icon (an add failure
                    # here must also mark the tray failed, same rule).
                    # The id is guaranteed nonzero (checked in _run), so
                    # the menu-dismissal WM_NULL posted by _show_menu can
                    # never be misread as a taskbar restart.
                    # BOUNDED RETRY: explorer broadcasts TaskbarCreated the
                    # moment its taskbar window exists — an immediate add
                    # can still fail while the shell finishes coming up
                    # (the icon then stayed missing until the NEXT
                    # explorer restart). A few spaced retries heal it.
                    if self._stop_requested:
                        return 0
                    ok = self._readd()
                    if not ok and not self._stop_requested:
                        self._start_readd_retry()
                    return 0
                if msg == WM_APP_SHUTDOWN:
                    _user32.DestroyWindow(hwnd)
                    return 0
                if msg == WM_DESTROY:
                    self._remove()
                    _user32.PostQuitMessage(0)
                    return 0
                return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)



            self._proc_ref = WNDPROC(wnd_proc)          # keep callback alive
            # declared handles: without restype, 64-bit Python truncates
            # HMODULE/HWND to c_int (32-bit) — usually harmless, not always
            _kernel32.GetModuleHandleW.restype = wintypes.HMODULE
            _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            _user32.CreateWindowExW.restype = wintypes.HWND
            _user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
            _user32.RegisterWindowMessageW.restype = wintypes.UINT
            _user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
            # explorer.exe restarts remove every tray icon; the shell
            # broadcasts this message after restarting — re-add on it or
            # the icon never comes back
            taskbar_created = _user32.RegisterWindowMessageW("TaskbarCreated")
            if not taskbar_created:
                # 0 == WM_NULL: without an id, the wndproc would misread
                # every menu-dismissal WM_NULL as a taskbar restart —
                # mark the tray failed instead of guessing
                self._failed = True
                self._ready.set()
                return
            hinst = _kernel32.GetModuleHandleW(None)
            wc = WNDCLASSW()
            wc.lpfnWndProc = self._proc_ref
            wc.hInstance = hinst
            # UNIQUE per instance: window classes are process-local, so
            # two TrayIcon objects in ONE process would collide on a fixed
            # name — RegisterClassW would fail and the second window would
            # silently be created with the FIRST instance's wndproc (its
            # menu clicks routed to the other instance's event queue)
            # id(self) ALONE is not enough: CPython reuses object ids —
            # a TrayIcon recreated at a recycled address would re-register
            # the DEAD instance's class (RegisterClassW fails with
            # ERROR_CLASS_ALREADY_EXISTS) and CreateWindowExW would then
            # succeed under the OLD class, routing every click into the
            # dead instance's event queue — an icon that does nothing,
            # forever. The process-wide sequence number never repeats.
            global _TRAY_SEQ
            _TRAY_SEQ += 1
            wc.lpszClassName = f"HookIPTrayWnd_{_TRAY_SEQ:04x}_{id(self):x}"
            _user32.RegisterClassW.restype = wintypes.ATOM
            if not _user32.RegisterClassW(ctypes.byref(wc)):
                # never create the window under a class this instance
                # does not own: its wndproc would be somebody else's
                self._failed = True
                self._ready.set()
                return
            self._class_name = wc.lpszClassName
            # never-visible top-level window (message-only windows are not
            # reliably delivered tray callbacks by all shells)
            self._hwnd = _user32.CreateWindowExW(
                0, wc.lpszClassName, "HookIP tray", 0, 0, 0, 0, 0,
                None, None, hinst, None)
            if not self._hwnd:
                self._failed = True
                self._ready.set()
                return
            # a failure INSIDE _add (a ctypes argument fault) must not
            # abandon the message loop — with the window alive but no
            # loop, every later click would queue forever and _failed
            # would never be revisited by the TaskbarCreated recovery
            _added = False
            try:
                _added = self._readd()
            except Exception:
                self._failed = True
            self._ready.set()
            if not _added and not self._stop_requested and self._hwnd:
                # explorer/shell can still be bringing the tray up at logon:
                # a single failed initial NIM_ADD used to mean NO icon for
                # the whole session (TaskbarCreated was already broadcast
                # before HookIP launched). Retry in the background bounded.
                self._start_readd_retry()
            msg = wintypes.MSG()
            while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                _user32.TranslateMessage(ctypes.byref(msg))
                _user32.DispatchMessageW(ctypes.byref(msg))
            # the loop ended WITHOUT a WM_QUIT (GetMessageW error, e.g. a
            # stomped hwnd): WM_DESTROY never ran, so its _remove never
            # ran — the icon would ghost in the tray. _remove() is guarded
            # by _visible, so the normal WM_DESTROY path no-ops here.
            self._remove()
            # AFTER THE LOOP NOTHING IS LEFT TO RECEIVE MESSAGES: destroy
            # the hidden window (if the loop ended without WM_DESTROY) and
            # free the window class it was created under - a class left
            # registered for the life of the process is a handle leak, and
            # DestroyWindow after WM_DESTROY is a harmless no-op.
            hwnd, self._hwnd = self._hwnd, None
            if hwnd:
                try:
                    _user32.DestroyWindow(hwnd)
                except Exception:      # noqa: BLE001 - exit path
                    pass
            cls, self._class_name = self._class_name, ""
            if cls:
                try:
                    _user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR,
                                                         wintypes.HINSTANCE]
                    _user32.UnregisterClassW.restype = wintypes.BOOL
                    _user32.UnregisterClassW(cls, hinst)
                except Exception:      # noqa: BLE001 - exit path
                    pass
        except Exception:
            self._failed = True
            self._ready.set()

    def _show_menu(self, hwnd):
        """Native context menu at the cursor, on the tray's own thread.

        The SetForegroundWindow + WM_NULL pair is REQUIRED: without it a
        menu opened from the tray (no window of ours owns the foreground)
        never receives the outside-click cancel and hangs on screen."""
        menu = _user32.CreatePopupMenu()
        if not menu:
            return
        try:
            # state line first, GRAYED (id 0 -> never selectable): the
            # menu is often the only surface the user sees (the window is
            # hidden to the tray), so it should say WHERE HookIP stands
            _user32.AppendMenuW(menu, MF_STRING | MF_GRAYED, 0,
                                self._title or "HookIP")
            _user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            if self._menu_starting:
                _user32.AppendMenuW(menu, MF_STRING | MF_GRAYED, MENU_TOGGLE,
                                    "⏳ Starting…")
            else:
                _user32.AppendMenuW(menu, MF_STRING, MENU_TOGGLE,
                                    "⏹ Stop proxy" if self._menu_running
                                    else "▶ Start proxy")
            _user32.AppendMenuW(menu, MF_STRING, MENU_SHOW, "Show HookIP")
            # The rescue item is IRRELEVANT while our own listener is up
            # (nothing to restore) — gray it honestly instead of offering
            # a "Restore internet" that silently does nothing.
            _user32.AppendMenuW(
                menu,
                (MF_STRING | MF_GRAYED) if self._menu_running else MF_STRING,
                MENU_RESTORE, "Restore internet")
            _user32.AppendMenuW(menu, MF_STRING, MENU_UPDATE,
                                "Check for updates")
            _user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            _user32.AppendMenuW(menu, MF_STRING, MENU_EXIT, "Exit")
            pt = POINT()
            _user32.GetCursorPos(ctypes.byref(pt))
            _user32.SetForegroundWindow(hwnd)
            cmd = _user32.TrackPopupMenuEx(
                menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                pt.x, pt.y, hwnd, None)
            # let the menu finish tracking BEFORE the foreground dance
            # completes — this posted WM_NULL is what makes Windows
            # deliver the click-away cancellation to our menu
            _user32.PostMessageW(hwnd, WM_NULL, 0, 0)
            ev = _menu_event(cmd or 0)
            if ev:
                self.events.put((ev,))
                _wake_tray(self)
        finally:
            _user32.DestroyMenu(menu)

    def _add(self):
        # stop() may race a background retry: never add an icon after the
        # stop request, and never with a destroyed window handle.
        if self._stop_requested or not self._hwnd:
            return False
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_TIP | (NIF_ICON if self._hicon else 0)
        nid.uCallbackMessage = WM_APP_TRAY
        nid.hIcon = self._hicon or None
        nid.szTip = self._title
        return bool(_shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))

    def _modify(self):
        if not self._hwnd:
            return
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        nid.uFlags = NIF_TIP | (NIF_ICON if self._hicon else 0)
        nid.hIcon = self._hicon or None
        nid.szTip = self._title
        return bool(_shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))

    def _remove(self):
        if not self._hwnd or not self._visible:
            return
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = 1
        _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
        self._visible = False
