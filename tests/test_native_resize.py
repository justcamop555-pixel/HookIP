"""Gate for the smooth-resize preview: the Direct2D/DirectWrite hook that
takes the OS modal size/move loop away from Tk so the relayout happens ONCE
per gesture instead of 30-60 times.

MEASURED BASELINE (the report: "always heavy lag with resize and drag app"):
a real HookIP resize step cost 50-69 ms (Dashboard), 85-93 ms (Settings) and
32-35 ms (Activity) while the same size change done in ONE snap cost 38.8 ms
total. The Python handlers measured ~0.15 ms - the cost is Tk's C-side
layout/paint per step. The helper replaces the per-step relayout with a
Direct2D stretch of the captured frame (0.35 ms/frame) and replays the
final geometry once at WM_EXITSIZEMOVE.

WHAT IS PINNED HERE:
  * the ABI: header declares the exports, Rust and C++ implement them, the
    bridge maps every one, the manifests list every one;
  * the helper's refusal contract (null hwnd, 1x1 client -> 0, never raise);
  * the live lifecycle on a REAL Tk toplevel (arm -> steps -> end) when the
    DLL can preview on this machine, with a visible SKIP otherwise;
  * the Win32 subclass (`hookip/nativewin.py`): a stub helper proves the
    exact calls (arm on WM_ENTERSIZEMOVE, step per suppressed message,
    end on WM_EXITSIZEMOVE, restore on uninstall), and a refused arm leaves
    Tk's own resize in place;
  * the app wiring: the hook is installed on a real App, `_gesture_live`
    consults it, and close uninstalls it.
"""
import os
import struct
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
    else:
        _fail += 1
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())


# ---------------------------------------------------------------------
# 1. THE ABI: header, both implementations, bridge, manifests
# ---------------------------------------------------------------------
_EXPORTS = (
    "hookip_resize_warm", "hookip_resize_arm", "hookip_resize_step",
    "hookip_resize_end", "hookip_resize_phase", "hookip_resize_available",
    "hookip_resize_release", "hookip_resize_install", "hookip_resize_uninstall",
)
_hdr = open(os.path.join(REPO, "native", "hookip_native.h"),
            encoding="utf-8").read()
_rs = open(os.path.join(REPO, "native", "hookip_native", "src", "resize.rs"),
           encoding="utf-8").read()
_cpp = open(os.path.join(REPO, "native", "hookip_native.cpp"),
            encoding="utf-8").read()
check("abi: the header declares every resize export",
      all(("HOOKIP_API int " + n + "(" in _hdr or
           "HOOKIP_API void " + n + "(" in _hdr) for n in _EXPORTS),
      str([n for n in _EXPORTS
           if (" " + n + "(") not in _hdr]))
check("abi: the header documents the phase constants",
      "HOOKIP_RESIZE_IDLE 0" in _hdr and "HOOKIP_RESIZE_PREVIEW 2" in _hdr
      and "HOOKIP_RESIZE_SETTLING 3" in _hdr, "")
check("abi: Rust exports every resize helper",
      all(("fn " + n + "(") in _rs for n in _EXPORTS),
      str([n for n in _EXPORTS if ("fn " + n + "(") not in _rs]))
check("abi: the C++ reference defines every resize helper",
      all(("HOOKIP_API int " + n + "(" in _cpp or
           "HOOKIP_API void " + n + "(" in _cpp) for n in _EXPORTS),
      str([n for n in _EXPORTS
           if (" " + n + "(") not in _cpp]))

from hookip import native, nativeinfo, nativewin   # noqa: E402
check("abi: the bridge maps each export to a wrapper",
      all(native._API_MAP.get(n) == n.replace("hookip_", "")
          for n in _EXPORTS), "")
check("abi: each wrapper exists in native.py",
      all(callable(getattr(native, n.replace("hookip_", ""), None))
          for n in _EXPORTS), "")
check("abi: each export has a capability description",
      all(n in nativeinfo.CAPABILITIES for n in _EXPORTS),
      str([n for n in _EXPORTS if n not in nativeinfo.CAPABILITIES]))
check("abi: each wrapper is listed as reached by the app"
      " (install/uninstall/phase/available/warm/release)",
      all(n.replace("hookip_", "") in native._LIVE_WRAPPERS
          for n in _EXPORTS
          if not n.endswith(("_arm", "_step", "_end"))), "")
check("abi: the direct arm/step/end wrappers still exist but are not app-called",
      all(callable(getattr(native, n.replace("hookip_", ""), None))
          and n.replace("hookip_", "") not in native._LIVE_WRAPPERS
          for n in _EXPORTS if n.endswith(("_arm", "_step", "_end"))), "")
_nat = open(os.path.join(REPO, "packaging", "build_native.bat"),
            encoding="utf-8").read()
check("abi: the import-library .def lists the resize exports",
      all(n in _nat for n in _EXPORTS), "")
_exe = open(os.path.join(REPO, "packaging", "build_exe.bat"),
            encoding="utf-8").read()
check("abi: build_exe verifies the resize exports in the DLL",
      all(n in _exe for n in _EXPORTS), "")

# The vtable indices are the ABI of the raw-COM calls: pinned as literals in
# the Rust source (the unit test in resize.rs checks them); a silent edit
# here would be an access violation in the host, so check the source holds
# the verified values.
_vt = {
    "VT_FACTORY_CREATE_HWND_RT": 14, "VT_RT_CREATE_BITMAP": 4,
    "VT_RT_CREATE_SOLID_COLOR_BRUSH": 8, "VT_RT_DRAW_BITMAP": 26,
    "VT_RT_DRAW_TEXT": 27, "VT_RT_FILL_ROUNDED_RECT": 19,
    "VT_RT_CLEAR": 47, "VT_RT_BEGIN_DRAW": 48,
    "VT_RT_END_DRAW": 49, "VT_HWND_RT_RESIZE": 58,
    "VT_HWND_RT_GET_PIXEL_SIZE": 54, "VT_DWRITE_CREATE_TEXT_FORMAT": 15,
    "VT_TF_SET_TEXT_ALIGNMENT": 3, "VT_TF_SET_PARAGRAPH_ALIGNMENT": 4,
    "VT_RELEASE": 2,
}
_bad_vt = []
for _k, _v in _vt.items():
    if f"const {_k}: usize = {_v};" not in _rs:
        _bad_vt.append(f"{_k}={_v}")
check("abi: the D2D/DirectWrite vtable indices are the verified values",
      not _bad_vt, str(_bad_vt))
# the +1 shift against the header's STDMETHOD order must be documented
check("abi: the module documents the vtable-order rule",
      "ID2D1Resource" in _rs and "GetFactory" in _rs, "")
# THE RENDERER CHOICES (each measured or SDK-verified, see resize.rs):
#  * dpi 96 on the render target: one DIP = one client pixel on every
#    display scale (the old 0.0 = desktop dpi stretched the preview to 2/3
#    of the client on a 150% laptop);
#  * present IMMEDIATELY: no v-sync wait on every drag frame;
#  * the size badge is a rounded dark card drawn with FillRoundedRectangle
#    (slot 19, verified against the SDK vtable);
#  * a same-size WM_WINDOWPOSCHANGED skips the draw (a move drag repeats the
#    same client size once per mouse move);
#  * no heap allocation per frame (the label is a stack [u16; 32]).
check("render: the render target uses dpi 96 (1 DIP = 1 client pixel)",
      "dpi_x: 96.0" in _rs and "dpi_y: 96.0" in _rs, "")
check("render: the render target presents immediately (no vsync wait)",
      "D2D_PRESENT_IMMEDIATELY" in _rs and "present_options: D2D_PRESENT_IMMEDIATELY" in _rs, "")
check("render: the size badge has a rounded backdrop (FillRoundedRectangle)",
      "VT_RT_FILL_ROUNDED_RECT" in _rs and "struct RoundedRect" in _rs
      and "badge_brush" in _rs, "")
check("render: a same-size step skips the frame",
      "onscreen_matches(st.previewed, st.drawn_w, st.drawn_h, "
      "st.cap_w, st.cap_h, uw, uh)" in _rs
      and "drawn_w != 0 && drawn_h != 0 && drawn_w == w && drawn_h == h" in _rs
      and "cap_w != 0 && cap_h != 0 && cap_w == w && cap_h == h" in _rs, "")
check("render: the per-frame label is a stack buffer (no Vec per frame)",
      "let mut buf = [0u16; 32];" in _rs and "format_size_label" in _rs, "")
check("render: the badge font follows the window dpi",
      "window_dpi(" in _rs and "text_format_dpi" in _rs, "")
check("lifecycle: the Tk child is hidden only at the first drawn frame",
      "let first_frame = !st.previewed;" in _rs
      and _rs.index("ShowWindow(st.child, SW_HIDE)") <
          _rs.index("outcome = draw_frame(st, uw, uh)"), "")
check("lifecycle: a gesture that never previewed replays no geometry",
      "let was_previewing = st.previewed;" in _rs
      and "if was_previewing {" in _rs, "")
check("lifecycle: a lost exit is settled when the modal capture is gone",
      "GetCapture() == hwnd" in _rs and "CAPTURE_SEEN.store(true" in _rs
      and "else if CAPTURE_SEEN.load(Ordering::Acquire)" in _rs
      and "let _ = end_locked(&mut st);" in _rs, "")
check("lifecycle: no GDI background erase paints over the preview frame",
      "WM_ERASEBKGND =>" in _rs and "if st.child_hidden {" in _rs
      and "return 1;" in _rs, "")
# THE CHAIN GOES THROUGH CallWindowProcW, NOT A FUNCTION-POINTER CAST.
# Measured: a direct cast of the SetWindowLongPtrW(GWLP_WNDPROC) return value
# skipped Tk's own window bookkeeping in the C++ reference - the toplevel
# resized to its OUTER frame size right after WM_ENTERSIZEMOVE, the phase
# jumped to 2 before any size change, and WM_PAINT never validated the client
# (>100 paints per update, then a stall after WM_EXITSIZEMOVE). The Rust
# helper always used the API; the C++ copy must too.
check("lifecycle: the C++ chain calls CallWindowProcW, not a raw cast",
      "CallWindowProcW(reinterpret_cast<WNDPROC>(chain)" in _cpp
      and "reinterpret_cast<FnCallWindowProc>(chain)" not in _cpp
      and _rs.count("CallWindowProcW(chain, hwnd, msg, wparam, lparam)") >= 1,
      "")
check("lifecycle: a stale render target (dead or other hwnd) is rebuilt",
      "rt_top" in _rs and "IsWindow(st.rt_top)" in _rs
      and "st.rt_top != st.top" in _rs, "")
check("lifecycle: the DIB is deselected before it is deleted",
      "SelectObject(st.memdc, st.dib_old)" in _rs
      and "if !st.memdc.is_null()" in _rs, "")
check("lifecycle: WM_NCDESTROY still forwards to Tk's own proc "
      "(OLD_PROC read before the match clears it)",
      "let chain = OLD_PROC.load" in _rs
      and _rs.index("let chain = OLD_PROC.load") < _rs.index("match msg {"),
      "")
# THE CPYTHON 3.15 CRASH GUARD: a ctypes (Python) window proc aborts the
# process once Tk runs an after() callback from inside it - measured on this
# machine even with NO hook at all (SendMessage WM_ENTERSIZEMOVE with one
# pending root.after(1, cb) kills CPython 3.15.2). The subclass must stay in
# the helper and nativewin.py must never install a Python window proc.
check("native proc: the subclass is a Rust wndproc, not a ctypes callback",
      "extern \"system\" fn resize_wndproc" in _rs
      and "SetWindowLongPtrW(" not in open(
          os.path.join(REPO, "hookip", "nativewin.py"), encoding="utf-8").read(),
      "")

# ---------------------------------------------------------------------
# 2. THE HELPER'S REFUSAL CONTRACT (never raises, bad ask -> 0)
# ---------------------------------------------------------------------
check("helper: resize_available() is a bool answer",
      native.resize_available() in (True, False))
check("helper: the phase starts idle",
      native.resize_phase() == 0, str(native.resize_phase()))
check("helper: arm refuses a null window",
      native.resize_arm(0, 0) is False)
check("helper: arm refuses a non-window handle",
      native.resize_arm(0x1234, 0) is False)
check("helper: step refuses a 1x1 client",
      native.resize_step(1, 1) is False)
check("helper: step refuses a negative size",
      native.resize_step(-4, 10) is False)
check("helper: step refuses an absurd size",
      native.resize_step(20000, 100) is False)
check("helper: end with nothing armed answers False",
      native.resize_end() is False)
native.resize_release()
check("helper: release leaves the phase idle",
      native.resize_phase() == 0)
check("helper: the wrappers survive a broken native module",
      native.resize_step("x", None) is False
      and native.resize_arm(None, None) is False)

# THE C++ REFERENCE IS BUILT AND TESTED TOO. packaging/build_native.bat
# compiles the SAME suite twice: test_native.exe linked to the shipped Rust
# DLL and test_native_cpp.exe linked to the C++ reference DLL
# (HookIPNativeCpp.dll). Nothing in the battery ran the second exe, so a
# Rust-only change that broke the C++ copy's self-test (its codes 0..98 now
# include the resize contract the Python bridge would read through
# hookip_native_impl) could ship silently. Run it here, visibly, when the
# build produced it.
_cpp_exe = os.path.join(REPO, "native", "build", "test_native_cpp.exe")
_cpp_dll = os.path.join(REPO, "native", "build", "HookIPNativeCpp.dll")
if os.path.isfile(_cpp_exe) and os.path.isfile(_cpp_dll):
    _cpp_run = subprocess.run([_cpp_exe], capture_output=True, text=True,
                              timeout=60)
    # a failure verdict only (bounded FAIL lines from the C++ exe, never
    # its PASS lines - see the note on the summary line below)
    _cpp_fails = [ln for ln in (_cpp_run.stdout or "").splitlines()
                  if ln.startswith("FAIL ")][:4]
    check("reference: the C++ helper passes its own suite",
          _cpp_run.returncode == 0,
          " | ".join(_cpp_fails) or ((_cpp_run.stderr or "")[-200:]))
    # The C++ suite prints its OWN "PASS ... <detail>" lines. Their count
    # is NOT this Python suite's check count - printing them made the
    # battery's summary-integrity check see more PASS lines than the
    # summary reports ("suite bug"). Keep the signal, drop the noise: one
    # non-PASS/FAIL line with the native suite's own summary only.
    _cpp_tail = [ln for ln in (_cpp_run.stdout or "").splitlines()
                 if "failure(s)" in ln]
    if _cpp_tail:
        print("native reference suite: " + _cpp_tail[-1].strip())
    # The self-test error codes ARE the ABI contract between the two
    # builds: code 87..98 are the resize refusal/availability/end checks
    # BOTH the Rust crate and the C++ reference must return (the Python
    # bridge treats any non-zero code as "this helper is broken, retire
    # it"). test_native.cpp's own "hookip_selftest passes on a healthy
    # build" check calls hookip_selftest() on the DLL the exe links, so
    # the codes above are executed against BOTH builds; this pins the
    # source-level parity of the tail codes so neither copy can drift.
    _lib_rs = open(os.path.join(REPO, "native", "hookip_native", "src",
                                "lib.rs"), encoding="utf-8").read()
    check("reference: both builds' self-tests end with the same codes",
          all(f"return {_c};" in _lib_rs and f"return {_c};" in _cpp
              for _c in (87, 95, 96, 97, 98)),
          "")
    check("reference: both builds guard the self-test's destructive resize "
          "checks behind the live-state probe",
          "let resize_live = resize::selftest_live_state();" in _lib_rs
          and "const bool resize_live = resize_selftest_live_state();" in _cpp
          and "pub(crate) fn selftest_live_state()" in _rs
          and "bool resize_selftest_live_state()" in _cpp,
          "")
else:
    print("SKIP reference: test_native_cpp.exe not built "
          "(run packaging\\build_native.bat)")
# The warm entry point takes the toplevel handle so the 170 ms render-target
# bring-up can happen at app start instead of inside the first drag.
check("abi: warm takes the toplevel handle in the header",
      "hookip_resize_warm(void* top_hwnd)" in _hdr, "")
check("abi: warm accepts an optional handle in the bridge",
      native.resize_warm(0) in (True, False)
      and native.resize_warm() in (True, False))

# ---------------------------------------------------------------------
# 3. THE PYTHON SWITCH with a stub helper (no DLL needed, exact calls)
# ---------------------------------------------------------------------
import ctypes                                               # noqa: E402
from ctypes import wintypes                                 # noqa: E402
import tkinter as tk                                        # noqa: E402

_u32 = ctypes.windll.user32
_u32.GetParent.argtypes = [wintypes.HWND]
_u32.GetParent.restype = wintypes.HWND
_u32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int,
                              ctypes.c_int, ctypes.c_int, ctypes.c_int,
                              ctypes.c_uint]
_u32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                              wintypes.LPARAM]

WM_ENTERSIZEMOVE = 0x0231
WM_EXITSIZEMOVE = 0x0232

_root = tk.Tk()
_root.title("resize-stub")
_root.geometry("640x420+70+70")
_root.deiconify()
tk.Frame(_root, bg="#12151c").pack(fill="both", expand=True)
for _ in range(20):
    _root.update()
_child = int(_root.winfo_id())
_top = int(_u32.GetParent(_child))


def _client_of(top):
    """The CLIENT width of a toplevel (window width includes the frame)."""
    _r = wintypes.RECT()
    _u32.GetClientRect.argtypes = [wintypes.HWND,
                                   ctypes.POINTER(wintypes.RECT)]
    _u32.GetClientRect(top, ctypes.byref(_r))
    return int(_r.right - _r.left)

# The window proc is the helper's own (`hookip_resize_install` in resize.rs):
# a Python ctypes WNDPROC is NOT safe - Tk can run a Python after() callback
# from inside the proc, and on CPython 3.15 a Python callback nested inside a
# ctypes callback aborts the process (measured). So the Python side is only
# a switch, and that is what this stub pins.
_src_win = open(os.path.join(REPO, "hookip", "nativewin.py"),
                encoding="utf-8").read()
check("switch: nativewin installs no Python window proc",
      "WINFUNCTYPE(" not in _src_win and "SetWindowLongPtrW(" not in _src_win
      and "CallWindowProcW(" not in _src_win, "")
check("switch: the helper owns the subclass (Rust wndproc + install export)",
      "fn resize_wndproc" in _rs and "fn hookip_resize_install(" in _rs
      and "fn hookip_resize_uninstall(" in _rs, "")
check("switch: the header declares install/uninstall",
      "hookip_resize_install(void* top_hwnd, void* child_hwnd)" in _hdr
      and "hookip_resize_uninstall(void)" in _hdr, "")


class _StubNative:
    """Records the calls and answers what the test asks for."""
    def __init__(self, install_ok=True, available=True):
        self.calls = []
        self.install_ok = install_ok
        self.available = available
        self.phase = 0

    def resize_available(self):
        return self.available

    def resize_install(self, top, child):
        self.calls.append(("install", top, child))
        return self.install_ok

    def resize_uninstall(self):
        self.calls.append(("uninstall",))
        return True

    def resize_phase(self):
        return self.phase


_stub = _StubNative()
_hook = nativewin.NativeResizeHook(_root, _stub)
check("switch: install subclasses a real Tk toplevel",
      _hook.install() is True and _hook.installed, nativewin.state()["why"])
check("switch: install passes the toplevel and the Tk child handle",
      _stub.calls == [("install", _top, _child)] or
      (_stub.calls and _stub.calls[0] == ("install", _hook.top, _child)),
      str(_stub.calls[:1]) + f" top={_top} child={_child} hook.top={_hook.top}")
check("switch: toplevel_of resolves the parent of the Tk child",
      nativewin.toplevel_of(_root) == _top
      and _hook.top == nativewin.toplevel_of(_root),
      f"{nativewin.toplevel_of(_root)} vs {_top}")
check("switch: a second install is a no-op (no second native call)",
      _hook.install() is True
      and sum(1 for c in _stub.calls if c[0] == "install") == 1,
      str(_stub.calls))
check("switch: active() is False while the helper is idle",
      _hook.active() is False)
_stub.phase = 1
check("switch: active() is True while the helper owns a gesture",
      _hook.active() is True)
_stub.phase = 2
check("switch: active() stays True in the preview phase",
      _hook.active() is True)
_stub.phase = 0
check("switch: active() is False again after the gesture",
      _hook.active() is False)
_hook.uninstall()
check("switch: uninstall calls the native restore once",
      _stub.calls.count(("uninstall",)) == 1, str(_stub.calls))
check("switch: uninstall clears installed", _hook.installed is False)
_hook.uninstall()
check("switch: uninstall is idempotent (no second native call)",
      _stub.calls.count(("uninstall",)) == 1, str(_stub.calls))
_stub.phase = 2
check("switch: active() is False once uninstalled even if a phase lingers",
      _hook.active() is False)
_stub.phase = 0

# A refused install leaves Tk's own resize in place and reports why.
_stub2 = _StubNative(install_ok=False)
_hook2 = nativewin.NativeResizeHook(_root, _stub2)
check("switch: a refused install does not claim to be installed",
      _hook2.install() is False and _hook2.installed is False
      and nativewin.state()["why"] == "install refused",
      nativewin.state()["why"])
_u32.SetWindowPos(_top, None, 0, 0, 700, 420, 0x2 | 0x4 | 0x10)
_root.update()
check("switch: a refused install leaves Tk's own resize working",
      int(_root.winfo_width()) == _client_of(_top),
      f"{_root.winfo_width()} vs {_client_of(_top)}")

# An unavailable helper means no subclass at all (and no native install call).
_stub3 = _StubNative(available=False)
_hook3 = nativewin.NativeResizeHook(_root, _stub3)
check("switch: an unavailable helper refuses to install",
      _hook3.install() is False and _hook3.installed is False
      and not _stub3.calls, nativewin.state()["why"])

# uninstall restores the proc (the window still works: a resize still lands).
_hook4 = nativewin.NativeResizeHook(_root, _StubNative())
_hook4.install()
check("switch: a second hook installs on the same toplevel",
      _hook4.installed is True)
_hook4.uninstall()
check("switch: uninstall uninstalls", _hook4.installed is False)
_u32.SetWindowPos(_top, None, 0, 0, 760, 420, 0x2 | 0x4 | 0x10)
_root.update()
_expect_760 = _client_of(_top)
check("switch: the window still resizes after uninstall",
      int(_root.winfo_width()) == _expect_760,
      f"{_root.winfo_width()} vs {_expect_760}")

# A REFUSED ARM MUST LEAVE THE HELPER IDLE: a previous gesture that lost
# its WM_EXITSIZEMOVE can leave a non-zero phase; the next arm that is
# refused (a dead handle, a failed capture) used to KEEP that stale phase,
# so the app's `_gesture_live()` deferred every heavy pass for the rest of
# the session. The next arm must answer 0 and the phase must be idle again.
if native.resize_available():
    _a_ok = native.resize_arm(_top, _child)
    _a_bad = native.resize_arm(0x1234, 0)
    check("lifecycle: a refused arm leaves the helper idle (no stale phase)",
          _a_ok is True and _a_bad is False
          and native.resize_phase() == 0,
          f"arm={_a_ok} bogus={_a_bad} phase={native.resize_phase()}")
    native.resize_release()
    # SELFTEST WITH THE LIVE APP HOOK: the Diagnostics page calls selfcheck()
    # long after startup installed the app's real subclass. The self-test must
    # return ok and leave the subclass installed (it used to uninstall it to
    # verify the refusal contract, return code 94, and retire the helper).
    _sc_install = native.resize_install(_top, _child)
    _sc_live = native.selfcheck()
    _sc_un = native.resize_uninstall()
    check("selftest: selfcheck passes while the app hook is installed "
          "and leaves it installed",
          _sc_install is True and _sc_live.get("ok") is True
          and _sc_live.get("state") in ("ok", "partial")
          and _sc_un is True,
          f"install={_sc_install} state={_sc_live.get('state')} "
          f"detail={_sc_live.get('detail')} uninstall={_sc_un}")
    # SELFTEST DURING A REAL GESTURE: the armed phase must survive too, not
    # just an installed idle subclass (the self-test's refusal checks used to
    # call arm(null) / release, which aborts a live preview).
    _sg_arm = native.resize_arm(_top, _child)
    _sg_phase = native.resize_phase()
    _sg_live = native.selfcheck() if _sg_arm else {}
    _sg_phase_after = native.resize_phase()
    native.resize_end()
    native.resize_release()
    if _sg_arm:
        check("selftest: selfcheck during an armed gesture keeps the phase",
              _sg_phase != 0 and _sg_live.get("ok") is True
              and _sg_phase_after == _sg_phase,
              f"phase={_sg_phase}->{_sg_phase_after} "
              f"state={_sg_live.get('state')}")
    else:
        print("SKIP selftest: selfcheck during an armed gesture keeps the "
              "phase (arm refused on this window)")
else:
    # The helper cannot preview here (no d2d1/dwrite or older DLL): the
    # positive half of the check did not run, so it is a visible SKIP, not
    # a PASS (rule 6: no false passes).
    print("SKIP lifecycle: a refused arm leaves the helper idle "
          "(helper cannot preview on this machine)")
_root.destroy()

# ---------------------------------------------------------------------
# 4. THE LIVE HELPER on a real window (the shipped path)
# ---------------------------------------------------------------------
if native.resize_available():
    _probe = r'''
import ctypes, sys
from ctypes import wintypes
sys.path.insert(0, r"%s")
import tkinter as tk
from hookip import native, nativewin
u = ctypes.windll.user32
u.GetParent.argtypes = [wintypes.HWND]; u.GetParent.restype = wintypes.HWND
u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
# POST (not Send) the gesture messages: a ctypes SendMessageW that makes Tk
# run a pending Python after() callback inside the window proc aborts CPython
# 3.15 (measured - plain Tk, no hook at all). Posting + root.update() is the
# real message-queue path the OS uses.
u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, ctypes.c_ssize_t]

def _pump(n=6):
    for _ in range(n):
        root.update()

root = tk.Tk(); root.title("live"); root.geometry("720x560+60+60"); root.deiconify()
fr = tk.Frame(root, bg="#12151c"); fr.pack(fill="both", expand=True)
for i in range(20):
    tk.Label(fr, text=f"row {i}", bg="#202634", fg="white").pack(padx=8, pady=1)
for _ in range(20): root.update()
child = root.winfo_id(); top = u.GetParent(child)
# a live Tk after() timer ticking through the whole gesture: the case that
# killed the old Python subclass - it must simply keep running.
_ticks = [0]
def _tick():
    _ticks[0] += 1
    root.after(15, _tick)
root.after(15, _tick)
# the warm path builds the render target up front (once, on its own)
import time as _t
u.IsWindowVisible.argtypes = [wintypes.HWND]
u.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
u.SetCapture.argtypes = [wintypes.HWND]; u.SetCapture.restype = wintypes.HWND
u.ReleaseCapture.restype = wintypes.BOOL
_w0 = _t.perf_counter()
_warm = native.resize_warm(top)
_warm_ms = (_t.perf_counter() - _w0) * 1000.0
hook = nativewin.NativeResizeHook(root, native)
installed = hook.install()
# A BARE GESTURE (a click on the title bar): arm + exit, no size message.
# It must not hide the Tk child (no flash) and must not replay any geometry
# (no relayout): zero root <Configure> events.
_cfg = []
root.bind("<Configure>", lambda e: _cfg.append(e.widget), add="+")
_pump(3); _cfg.clear()
u.PostMessageW(top, 0x0231, 0, 0); _pump(4)
_bare_child_vis = bool(u.IsWindowVisible(child))
u.PostMessageW(top, 0x0232, 0, 0); _pump(8)
_bare_cfg = sum(1 for w in _cfg if w is root)
_bare_child_after = bool(u.IsWindowVisible(child))
# A MOVE STEP (same client size while armed) is swallowed with NO hide and
# NO draw: the phase stays 1 (armed) and the window keeps its live content.
u.PostMessageW(top, 0x0231, 0, 0); _pump(4)
_rr = wintypes.RECT(); u.GetWindowRect(top, ctypes.byref(_rr))
u.SetWindowPos(top, None, _rr.left + 20, _rr.top, _rr.right - _rr.left,
               _rr.bottom - _rr.top, 0x2 | 0x4 | 0x10)
_pump(4)
_move_phase = native.resize_phase()
_move_child_vis = bool(u.IsWindowVisible(child))
u.PostMessageW(top, 0x0232, 0, 0); _pump(4)
# THE LOST-EXIT GUARD: capture held (a real modal loop) then lost without
# WM_EXITSIZEMOVE -> the next message settles the gesture instead of leaving
# the child hidden and phase 2 forever.
u.PostMessageW(top, 0x0231, 0, 0); _pump(4)
u.SetCapture(top)
u.SetWindowPos(top, None, _rr.left + 20, _rr.top, _rr.right - _rr.left - 30,
               _rr.bottom - _rr.top, 0x2 | 0x4 | 0x10)
_pump(4)
_lost_phase_hidden = native.resize_phase()
_lost_child_hidden = not bool(u.IsWindowVisible(child))
u.ReleaseCapture()
u.PostMessageW(top, 0, 0, 0)
_pump(4)
_lost_phase_after = native.resize_phase()
_lost_child_after = bool(u.IsWindowVisible(child))
# THE STALE-RT GUARD: a second window in the same process (the first one is
# destroyed WITHOUT resize_release) gets its own render target, not the
# cached one bound to the dead window.
_top_a = top
_ra = tk.Toplevel(root); _ra.geometry("400x300+90+90")
tk.Frame(_ra, bg="#202020").pack(fill="both", expand=True)
_pump(4)
_a_top = u.GetParent(_ra.winfo_id())
_a_warm = native.resize_warm(_a_top)
_a_arm = native.resize_arm(_a_top, _ra.winfo_id())
_a_step = native.resize_step(360, 280)
_a_phase = native.resize_phase()
_a_end = native.resize_end()
_ra.destroy(); _pump(2)
_b_arm = native.resize_arm(top, child)
_b_step = native.resize_step(700, 500)
_b_end = native.resize_end()
# THE WM_PAINT STORM: with the preview up (child hidden), a plain
# root.update() loop must stay FAST. Broken (measured in the C++ reference
# before the BeginPaint guard): >100 WM_PAINTs per update, then a stall of
# the Tk thread (the test never returns). 200 updates on a healthy helper
# take a few milliseconds.
_u_arm = native.resize_arm(top, child)
_u_step = native.resize_step(740, 520)
_u_storm_t0 = _t.perf_counter()
for _ui in range(200):
    root.update()
_u_storm_ms = (_t.perf_counter() - _u_storm_t0) * 1000.0
_u_phase = native.resize_phase()
native.resize_end()
_start_ticks = _ticks[0]
u.PostMessageW(top, 0x0231, 0, 0)
_pump()
armed_phase = native.resize_phase()
w0 = root.winfo_width()
u.SetWindowPos(top, None, 0, 0, 800, 560, 0x2 | 0x4 | 0x10)
_pump()
mid = root.winfo_width()
phase_mid = native.resize_phase()
u.PostMessageW(top, 0x0232, 0, 0)
_pump(10)
after = root.winfo_width()
_rc = wintypes.RECT(); u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
u.GetClientRect(top, ctypes.byref(_rc))
final_client = _rc.right - _rc.left
phase_after = native.resize_phase()
_ticks_ran = _ticks[0] > _start_ticks
# A second gesture right after the first: with the render target kept alive
# the arm is the cheap path (measured 8 ms vs 187 ms cold).
_t0 = _t.perf_counter()
_arm2 = native.resize_arm(top, child)
_arm2_ms = (_t.perf_counter() - _t0) * 1000.0
# Frame cost: a NEW size draws (D2D resize + bitmap + badge), the SAME size
# again is the skip path (measured 0.65 ms vs 0.001 ms).
_t0 = _t.perf_counter()
for _i in range(30):
    native.resize_step(700 + _i, 560)
_new_ms = (_t.perf_counter() - _t0) * 1000.0 / 30.0
_t0 = _t.perf_counter()
for _i in range(30):
    native.resize_step(729, 560)
_same_ms = (_t.perf_counter() - _t0) * 1000.0 / 30.0
native.resize_end()
# WM_NCDESTROY WHILE ARMED: destroying the subclassed toplevel with a
# gesture still armed must settle the phase back to idle (no window left to
# end it, so the helper would otherwise stay "gesture live" forever).
u.PostMessageW(top, 0x0231, 0, 0); _pump(4)
_nc_before = native.resize_phase()
root.destroy()
_nc_after = native.resize_phase()
hook.uninstall()
print("RESULT", installed, w0, mid, phase_mid, after, phase_after, final_client,
      _warm, round(_warm_ms, 1), _arm2, round(_arm2_ms, 1), armed_phase, _ticks_ran,
      round(_new_ms, 3), round(_same_ms, 4),
      _bare_child_vis, _bare_cfg, _bare_child_after,
      _move_phase, _move_child_vis,
      _lost_phase_hidden, _lost_child_hidden, _lost_phase_after, _lost_child_after,
      _a_warm, _a_arm, _a_step, _a_end, _b_arm, _b_step, _b_end,
      _nc_before, _nc_after,
      _u_arm, _u_step, round(_u_storm_ms, 1), _u_phase)
''' % REPO
    _tmp = os.path.join(tempfile.gettempdir(), "hkip_resize_probe.py")
    with open(_tmp, "w", encoding="utf-8") as _fh:
        _fh.write(_probe)
    _out = subprocess.run([sys.executable, _tmp], capture_output=True,
                          text=True, timeout=120)
    _line = [ln for ln in (_out.stdout or "").splitlines()
             if ln.startswith("RESULT")]
    check("live: the probe ran to completion", bool(_line),
          (_out.stderr or "")[-120:])
    if _line:
        _p = _line[-1].split()
        _inst, _w0, _mid, _pm, _after, _pa, _fin = (
            _p[1] == "True", int(_p[2]), int(_p[3]), int(_p[4]),
            int(_p[5]), int(_p[6]), int(_p[7]))
        _warm_ok = _p[8] == "True"
        _warm_ms = float(_p[9])
        _arm2_ok = _p[10] == "True"
        _arm2_ms = float(_p[11])
        _armed_phase = int(_p[12])
        _ticks_ran = _p[13] == "True"
        _new_ms = float(_p[14])
        _same_ms = float(_p[15])
        _bare_child_vis = _p[16] == "True"
        _bare_cfg = int(_p[17])
        _bare_child_after = _p[18] == "True"
        _move_phase = int(_p[19])
        _move_child_vis = _p[20] == "True"
        _lost_phase_hidden = int(_p[21])
        _lost_child_hidden = _p[22] == "True"
        _lost_phase_after = int(_p[23])
        _lost_child_after = _p[24] == "True"
        _a_vals = tuple(x == "True" for x in _p[25:29])
        _b_vals = tuple(x == "True" for x in _p[29:32])
        _nc_before = int(_p[32])
        _nc_after = int(_p[33])
        _u_arm = _p[34] == "True"
        _u_step = _p[35] == "True"
        _u_storm_ms = float(_p[36])
        _u_phase = int(_p[37])
        check("live: the hook installs on a real window", _inst)
        check("live: WM_ENTERSIZEMOVE arms the native preview", _armed_phase == 1,
              f"phase={_armed_phase}")
        check("live: the preview defers Tk mid-gesture",
              _mid == _w0 and _pm == 2, f"mid={_mid} phase={_pm}")
        check("live: the gesture ends with Tk at the final size",
              _after == _fin and _pa == 0,
              f"after={_after} final={_fin} phase={_pa}")
        check("live: Tk's own after() timer keeps ticking through the gesture",
              _ticks_ran, "")
        check("live: warming with the toplevel brings the render target up",
              _warm_ok, f"{_warm_ms:.1f} ms (cold device bring-up)")
        # The cap SCALES with the cold bring-up measured in the same probe:
        # an absolute 80 ms limit flaked whenever another process descheduled
        # the probe for 100 ms, while a cold arm costs ~the whole warm-up
        # (measured 187 ms vs ~170 ms warm, against ~8 ms for the reuse).
        _arm2_cap = max(80.0, _warm_ms * 0.9)
        check("live: the next gesture reuses the render target (fast arm)",
              _arm2_ok and _arm2_ms < _arm2_cap,
              f"arm {_arm2_ms:.1f} ms (cap {_arm2_cap:.1f}) vs "
              f"{_warm_ms:.1f} ms cold device bring-up")
        check("live: a new-size preview frame is sub-millisecond",
              _new_ms < 5.0, f"{_new_ms:.3f} ms/frame")
        check("live: a same-size step skips the frame (cheaper than drawing)",
              _same_ms <= max(0.05, _new_ms * 0.5),
              f"same {_same_ms:.4f} ms vs new {_new_ms:.3f} ms")
        check("live: a bare gesture never hides the Tk child (no flash)",
              _bare_child_vis and _bare_child_after, "")
        check("live: a bare gesture triggers no Tk relayout",
              _bare_cfg == 0, f"root Configure events={_bare_cfg}")
        check("live: a same-size move step hides nothing and draws nothing",
              _move_phase == 1 and _move_child_vis,
              f"phase={_move_phase} child_visible={_move_child_vis}")
        check("live: a lost WM_EXITSIZEMOVE is detected via capture and settled",
              _lost_phase_hidden == 2 and _lost_child_hidden
              and _lost_phase_after == 0 and _lost_child_after,
              f"hidden={_lost_phase_hidden}/{_lost_child_hidden} "
              f"after={_lost_phase_after}/{_lost_child_after}")
        check("live: a second window gets its own render target (stale-RT guard)",
              all(_a_vals) and all(_b_vals),
              f"a={_a_vals} b={_b_vals}")
        check("live: destroying an armed toplevel settles the phase to idle",
              _nc_before == 1 and _nc_after == 0,
              f"before={_nc_before} after={_nc_after}")
        check("live: a preview-up update loop stays fast (no WM_PAINT storm)",
              _u_arm and _u_step and _u_phase == 2 and _u_storm_ms < 1500.0,
              f"arm={_u_arm} step={_u_step} phase={_u_phase} "
              f"200 updates in {_u_storm_ms:.1f} ms")
    try:
        os.remove(_tmp)
    except OSError:
        pass
else:
    # A skipped check is NOT a pass: the summary must not count a preview
    # that never ran. The SKIP line is what the battery's skip counter reads.
    print("SKIP resize preview: helper unavailable - the Tk fallback stays")

# ---------------------------------------------------------------------
# 4b. THE C++ REFERENCE IMPLEMENTATION, LIVE: the same gesture on a real
#     Tk toplevel through HookIPNativeCpp.dll. The battery must prove BOTH
#     implementations behave (not only compile + self-test): a bug fixed
#     only in the Rust copy (the WM_PAINT storm above was C++-only) would
#     otherwise ship silently in the reference build.
# ---------------------------------------------------------------------
_cpp_live_dll = os.path.join(REPO, "native", "build", "HookIPNativeCpp.dll")
if os.path.isfile(_cpp_live_dll):
    _cpp_probe = r'''
import ctypes, sys, time
from ctypes import wintypes
sys.path.insert(0, r"%s")
import tkinter as tk
from hookip import native, nativewin
# Point the bridge at the C++ reference DLL and set every export's
# prototypes exactly like native._load() does for the shipped DLL.
u = ctypes.windll.user32
u.GetParent.argtypes = [wintypes.HWND]; u.GetParent.restype = wintypes.HWND
u.IsWindowVisible.argtypes = [wintypes.HWND]
u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, ctypes.c_ssize_t]
u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
dll = ctypes.CDLL(r"%s")
dll.hookip_native_abi.restype = ctypes.c_uint32
abi = int(dll.hookip_native_abi())
impl_fn = getattr(dll, "hookip_native_impl", None)
if impl_fn is not None:
    impl_fn.argtypes = []; impl_fn.restype = ctypes.c_int
impl = int(impl_fn()) if impl_fn is not None else -1
for _name, _args in (
        ("hookip_resize_warm", [ctypes.c_void_p]),
        ("hookip_resize_arm", [ctypes.c_void_p, ctypes.c_void_p]),
        ("hookip_resize_step", [ctypes.c_int32, ctypes.c_int32]),
        ("hookip_resize_end", []), ("hookip_resize_phase", []),
        ("hookip_resize_available", []), ("hookip_resize_release", []),
        ("hookip_resize_install", [ctypes.c_void_p, ctypes.c_void_p]),
        ("hookip_resize_uninstall", [])):
    _f = getattr(dll, _name, None)
    if _f is not None:
        _f.argtypes = _args
        _f.restype = None if _name.endswith("_release") else ctypes.c_int
native._dll = dll
native._loaded = True
native._load_error = ""
native._REFUSED = False
avail = native.resize_available()
root = tk.Tk(); root.title("live-cpp"); root.geometry("720x560+60+60"); root.deiconify()
fr = tk.Frame(root, bg="#12151c"); fr.pack(fill="both", expand=True)
for i in range(20):
    tk.Label(fr, text=f"row {i}", bg="#202634", fg="white").pack(padx=8, pady=1)
for _ in range(20): root.update()
child = root.winfo_id(); top = u.GetParent(child)
def _pump(n=6):
    for _ in range(n):
        root.update()
warm = native.resize_warm(top)
hook = nativewin.NativeResizeHook(root, native)
installed = hook.install()
u.PostMessageW(top, 0x0231, 0, 0); _pump()
armed_phase = native.resize_phase()
w0 = root.winfo_width()
u.SetWindowPos(top, None, 0, 0, 800, 560, 0x2 | 0x4 | 0x10)
_pump()
mid = root.winfo_width(); phase_mid = native.resize_phase()
# THE WM_PAINT STORM: 200 plain updates with the preview up must stay fast
# (broken C++ reference: >100 paints per update, then a stall).
t0 = time.perf_counter()
for _ in range(200):
    root.update()
storm_ms = (time.perf_counter() - t0) * 1000.0
u.PostMessageW(top, 0x0232, 0, 0); _pump(10)
after = root.winfo_width()
rc = wintypes.RECT(); u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
u.GetClientRect(top, ctypes.byref(rc))
final_client = rc.right - rc.left
phase_after = native.resize_phase()
root.destroy()
print("RESULT", abi, impl, avail, warm, installed, armed_phase, w0, mid, phase_mid,
      round(storm_ms, 1), after, final_client, phase_after)
''' % (REPO, _cpp_live_dll)
    _ctmp = os.path.join(tempfile.gettempdir(), "hkip_resize_cpp_probe.py")
    with open(_ctmp, "w", encoding="utf-8") as _fh:
        _fh.write(_cpp_probe)
    _cout = subprocess.run([sys.executable, _ctmp], capture_output=True,
                           text=True, timeout=120)
    _cline = [ln for ln in (_cout.stdout or "").splitlines()
              if ln.startswith("RESULT")]
    check("live cpp: the reference probe ran to completion", bool(_cline),
          (_cout.stderr or "")[-160:])
    if _cline:
        _c = _cline[-1].split()
        _c_abi, _c_impl = int(_c[1]), int(_c[2])
        _c_avail = _c[3] == "True"
        _c_warm, _c_inst = _c[4] == "True", _c[5] == "True"
        _c_armed = int(_c[6])
        _c_w0, _c_mid, _c_pm = int(_c[7]), int(_c[8]), int(_c[9])
        _c_storm = float(_c[10])
        _c_after, _c_fin, _c_pa = int(_c[11]), int(_c[12]), int(_c[13])
        check("live cpp: the reference DLL is the C++ implementation",
              _c_abi == 1 and _c_impl == 1,
              f"abi={_c_abi} impl={_c_impl}")
        if _c_avail:
            check("live cpp: WM_ENTERSIZEMOVE arms the preview", _c_inst and _c_armed == 1,
                  f"installed={_c_inst} phase={_c_armed}")
            check("live cpp: the preview defers Tk mid-gesture",
                  _c_mid == _c_w0 and _c_pm == 2, f"mid={_c_mid} phase={_c_pm}")
            check("live cpp: a preview-up update loop stays fast (no WM_PAINT storm)",
                  _c_storm < 1500.0, f"200 updates in {_c_storm:.1f} ms")
            check("live cpp: the gesture ends with Tk at the final size",
                  _c_after == _c_fin and _c_pa == 0,
                  f"after={_c_after} final={_c_fin} phase={_c_pa}")
        else:
            print("SKIP live cpp: the reference helper cannot preview on this machine")
    try:
        os.remove(_ctmp)
    except OSError:
        pass
else:
    print("SKIP live cpp: HookIPNativeCpp.dll not built "
          "(run packaging\\build_native.bat)")

# ---------------------------------------------------------------------
# 4c. DIRECT API END (native.resize_end() from Python) in BOTH builds
# ---------------------------------------------------------------------
# The hook's own WM_EXITSIZEMOVE path ends the gesture inside the window
# proc, where the C++ reference's TryResizeLock has t_in_resize == 0. A
# DIRECT hookip_resize_end() call holds the state lock (t_in_resize > 0),
# so nested WM_WINDOWPOSCHANGED messages from end_locked's
# SetWindowPos(SWP_FRAMECHANGED) used to be answered with DefWindowProcW in
# the C++ reference while the Rust helper chained them to Tk: Tk missed the
# geometry replay. Both builds must end with Tk at the final size.
_direct_tpl = r'''
import ctypes, sys
from ctypes import wintypes
sys.path.insert(0, r"%REPO%")
import tkinter as tk
from hookip import native, nativewin
dll = ctypes.CDLL(r"%DLL%")
for _name, _args in (
        ("hookip_resize_warm", [ctypes.c_void_p]),
        ("hookip_resize_arm", [ctypes.c_void_p, ctypes.c_void_p]),
        ("hookip_resize_step", [ctypes.c_int32, ctypes.c_int32]),
        ("hookip_resize_end", []), ("hookip_resize_phase", []),
        ("hookip_resize_available", []), ("hookip_resize_release", []),
        ("hookip_resize_install", [ctypes.c_void_p, ctypes.c_void_p]),
        ("hookip_resize_uninstall", [])):
    _f = getattr(dll, _name, None)
    if _f is not None:
        _f.argtypes = _args
        _f.restype = None if _name.endswith("_release") else ctypes.c_int
native._dll = dll
native._loaded = True
native._load_error = ""
native._REFUSED = False
avail = native.resize_available()
if not avail:
    print("RESULT unavailable")
    raise SystemExit(0)
u = ctypes.windll.user32
u.GetParent.argtypes = [wintypes.HWND]; u.GetParent.restype = wintypes.HWND
u.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, ctypes.c_ssize_t]
u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
u.IsWindowVisible.argtypes = [wintypes.HWND]
def _pump(n=6):
    for _ in range(n):
        root.update()
root = tk.Tk(); root.title("direct-end"); root.geometry("720x560+60+60"); root.deiconify()
fr = tk.Frame(root, bg="#12151c"); fr.pack(fill="both", expand=True)
for i in range(20):
    tk.Label(fr, text=f"row {i}", bg="#202634", fg="white").pack(padx=8, pady=1)
for _ in range(20): root.update()
child = root.winfo_id(); top = u.GetParent(child)
warm = native.resize_warm(top)
hook = nativewin.NativeResizeHook(root, native)
installed = hook.install()
u.PostMessageW(top, 0x0231, 0, 0); _pump()
armed = native.resize_phase()
w0 = root.winfo_width()
u.SetWindowPos(top, None, 0, 0, 800, 560, 0x2 | 0x4 | 0x10)
_pump()
mid = root.winfo_width(); pm = native.resize_phase()
ended = native.resize_end()
_pump(10)
after = root.winfo_width()
rc = wintypes.RECT(); u.GetClientRect(top, ctypes.byref(rc))
fin = rc.right - rc.left
p_after = native.resize_phase()
visible = bool(u.IsWindowVisible(child))
root.destroy()
hook.uninstall()
print("RESULT", warm, installed, armed, w0, mid, pm, ended, after, fin,
      p_after, visible)
'''
for _dn, _dp in (("rust", os.path.join(REPO, "native", "build",
                                       "HookIPNative.dll")),
                 ("cpp", os.path.join(REPO, "native", "build",
                                      "HookIPNativeCpp.dll"))):
    if not os.path.isfile(_dp):
        print(f"SKIP direct end {_dn}: DLL not built "
              "(run packaging\\build_native.bat)")
        continue
    _dtmp = os.path.join(tempfile.gettempdir(),
                         f"hkip_resize_direct_{_dn}.py")
    with open(_dtmp, "w", encoding="utf-8") as _fh:
        _fh.write(_direct_tpl.replace("%REPO%", REPO).replace("%DLL%", _dp))
    _dout = subprocess.run([sys.executable, _dtmp], capture_output=True,
                           text=True, timeout=120)
    try:
        os.remove(_dtmp)
    except OSError:
        pass
    _dline = [ln for ln in (_dout.stdout or "").splitlines()
              if ln.startswith("RESULT")]
    if not _dline or _dline[-1].split()[1] == "unavailable":
        if _dline and _dline[-1].split()[1] == "unavailable":
            print(f"SKIP direct end {_dn}: helper cannot preview on this machine")
        else:
            check(f"direct end {_dn}: the probe ran to completion", False,
                  (_dout.stderr or "")[-160:])
        continue
    _d = _dline[-1].split()
    _warm, _inst, _armed = _d[1] == "True", _d[2] == "True", int(_d[3])
    _dw0, _dmid, _dpm = int(_d[4]), int(_d[5]), int(_d[6])
    _dend, _dafter, _dfin = _d[7] == "True", int(_d[8]), int(_d[9])
    _dpa, _dvis = int(_d[10]), _d[11] == "True"
    check(f"direct end {_dn}: a direct resize_end() replays final geometry to Tk",
          _warm and _inst and _armed == 1 and _dw0 == _dmid and _dpm == 2
          and _dend and _dpa == 0 and _dvis and _dafter == _dfin,
          f"armed={_armed} mid={_dmid}/{_dw0} phase_mid={_dpm} "
          f"end={_dend} after={_dafter}/{_dfin} phase={_dpa} child={_dvis}")

# ---------------------------------------------------------------------
# 5. THE APP WIRING
# ---------------------------------------------------------------------
from hookip import app as appmod, config                      # noqa: E402
from _sandbox import stub_update_check as _stub_update_check  # noqa: E402
_stub_update_check()

_src_app = open(os.path.join(REPO, "hookip", "app.py"),
                encoding="utf-8").read()
check("app: the app installs the resize hook after the window exists",
      "def _install_resize_hook" in _src_app
      and "_install_resize_hook" in _src_app
      and "nativewin.NativeResizeHook" in _src_app, "")
check("app: the hook is uninstalled before the root is destroyed",
      "_rh.uninstall()" in _src_app
      and _src_app.index("_rh.uninstall()") < _src_app.rindex(
          "self.root.destroy()"), "")
check("app: _gesture_live consults the hook phase",
      "_h.active()" in _src_app and "_resize_hook" in _src_app, "")
check("app: the helper is warmed at start, not on the first drag",
      "resize_warm(_top_w)" in _src_app
      and "toplevel_of(self.root)" in _src_app, "")
check("app: the render-target warm runs on a worker, not the UI thread",
      "_warm_resize_worker" in _src_app
      and "resize_warm(0)" in _src_app
      and 'name="hookip-resize-warm"' in _src_app, "")
check("app: the resize hook install is deferred past the splash hold",
      "_after_tracked(900, self._install_resize_hook)" in _src_app, "")

_tmpdir = tempfile.mkdtemp(prefix="resize_")
config.APP_DIR = _tmpdir
config.SETTINGS_PATH = os.path.join(_tmpdir, "settings.json")
_root2 = tk.Tk()
_root2.geometry("820x700+60+60")
_win = appmod.App(_root2)
_root2.deiconify()
_root2.update()
for _ in range(20):
    _root2.update()
_win._install_resize_hook()
_hk = getattr(_win, "_resize_hook", None)
check("app: a real App installs (or records the refusal of) the hook",
      _hk is not None, str(nativewin.state()))
if _hk is not None and _hk.installed:
    _win._resize_until = 0.0
    _win._move_until = 0.0
    # A gesture in progress: the hook answers active() because the helper's
    # phase is not idle. Drive that through a stub helper so the test does
    # not depend on a real drag happening.
    _saved_native = _hk._native
    _hk._native = _StubNative()
    _hk._native.phase = 2
    check("app: _gesture_live is True while the preview owns a gesture",
          _win._gesture_live() is True, "")
    _hk._native.phase = 0
    check("app: _gesture_live is False again after the gesture",
          _win._gesture_live() is False, "")
    _hk._native = _saved_native
try:
    _win.on_close()
except Exception:          # noqa: BLE001 - close in a test must not fail
    pass
try:
    _root2.destroy()
except tk.TclError:
    pass

# ---------------------------------------------------------------------
print(f"\nSummary: {_pass}/{_pass + _fail} passed")
sys.exit(0 if _fail == 0 else 1)
