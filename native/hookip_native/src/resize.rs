//! Smooth window resize: a Direct2D preview + a DirectWrite size badge, with
//! the Tk relayout deferred to the END of the gesture.
//!
//! THE PROBLEM (measured, not assumed). Dragging the window edge costs Tk
//! 30-90 ms PER FRAME on the real app: Dashboard 50-69 ms, Activity 32-35 ms
//! and Settings 85-93 ms per resize step, while the SAME size change done in
//! ONE snap cost 38.8 ms in total (a 13x difference for the same end
//! state). The cost is Tk's C-side layout and paint of every widget; the
//! Python handlers measured ~0.15 ms for the whole step. Dragging the window
//! BODY has the same shape (a move still emits <Configure> and the shell
//! repaints), which is why the report says "always heavy lag with resize and
//! drag".
//!
//! THE SHAPE OF THE FIX. Windows runs a modal size/move loop while the mouse
//! button is held and sends WM_WINDOWPOSCHANGED (not WM_SIZE - measured; Tk
//! never sees WM_SIZE on its toplevel) for every mouse move. This module
//! takes that loop away from Tk for the duration of the gesture:
//!
//!   1. arm    - on WM_ENTERSIZEMOVE: capture the client area into a DIB
//!               (PrintWindow - measured 4-6 ms once), build the D2D DIB
//!               render target (measured 170 ms the FIRST time in a process,
//!               0.3 ms afterwards; `hookip_resize_warm` pays that at app
//!               start so a gesture does not). The Tk child is NOT hidden
//!               yet: a click or a MOVE drag never changes the size;
//!   2. step   - on every suppressed WM_WINDOWPOSCHANGED: stretch the
//!               captured bitmap over the new client with Direct2D and draw
//!               the new "W x H" with DirectWrite (measured 0.65 ms/frame
//!               total, against 50-90 ms for the Tk relayout); the FIRST
//!               drawn frame hides the Tk child so the parent surface (the
//!               D2D render target) is visible. A same-size step (a move
//!               drag) draws nothing, hides nothing, and is swallowed so
//!               Tk keeps showing its own live content with ZERO relayout;
//!   3. end    - on WM_EXITSIZEMOVE: ONLY if a preview frame was drawn, show
//!               the Tk child again, Resize the render target and replay
//!               the final geometry ONCE (SWP_FRAMECHANGED on the
//!               SetWindowPos and the real WINDOWPOSCHANGED to Tk's own
//!               proc), so Tk lays the content out exactly once for the
//!               final size instead of 30-60 times during the drag. A click
//!               or a move drag never hid the child, so Tk gets no replay
//!               and no relayout at all.
//!
//! LOST-EXIT GUARD: a real modal loop holds the mouse capture on the
//! toplevel for the whole drag (measured). The window proc records that and,
//! if capture is gone without a WM_EXITSIZEMOVE (session lock, desktop
//! switch, a modal dialog taking the loop), settles the gesture on the next
//! message instead of leaving the child hidden and `_gesture_live` true for
//! the rest of the session.
//!
//! The window-proc subclass itself lives HERE (`hookip_resize_install`, the
//! `resize_wndproc` below), so the whole gesture runs in native code with no
//! Python on the stack: Tk's own event handling can invoke Python callbacks
//! while we hold the proc, and on CPython 3.15 that is fatal when a Python
//! callback is nested inside a ctypes callback (see the comment at
//! `resize_wndproc`). `hookip/nativewin.py` is only the Python-side switch:
//! resolve the toplevel, call `resize_install` / `resize_uninstall`, report
//! the phase.
//!
//! WHY THIS FILE IS RAW FFI. Cargo has NO dependencies on purpose (offline
//! build), so Win32, D2D1 and DirectWrite are reached through `extern
//! "system"` declarations and hand-written COM vtable indices. The indices
//! were verified against the SDK headers AND empirically against the live
//! objects in a test that ran the real calls (CreateBitmap 4,
//! CreateSolidColorBrush 8, DrawBitmap 26, DrawText 27, Clear 47, BeginDraw
//! 48, EndDraw 49, hwnd Resize 58, GetPixelSize 54; the +1 shift against the
//! header's PURE-method order is ID2D1Resource::GetFactory). DirectWrite:
//! CreateTextFormat 15 (IDWriteFactory), SetTextAlignment 3,
//! SetParagraphAlignment 4, SetWordWrapping 5 (IDWriteTextFormat) - checked
//! with the real typed interfaces in the same probe. A wrong index here is
//! an access violation in the host process, so the indices are pinned by
//! unit tests that compare them with the header's documented order, not by
//! memory.
//!
//! THE BADGE TEXT IS MEASURED, NOT GUESSED: with the real DirectWrite
//! layout (15 px Segoe UI SemiBold) the widest digit em is 0.555, the
//! multiplication sign 0.694 and the space 0.275; a size label is digits,
//! two spaces and one sign, so `len * font_px * 0.56` is ALWAYS wider than
//! the real advance (measured 68.99 px for "820 x 684" against a 75.6 px
//! box, 98.07 px for "16384 x 16384" against 109.2 px). The format is also
//! created with DWRITE_WORD_WRAPPING_NO_WRAP so a long label can never wrap
//! into a second line inside the badge.
//!
//! DEVICE LOSS: EndDraw (or Resize) can return D2DERR_RECREATE_TARGET after
//! a GPU reset, an RDP reconnect or a session lock. The cached render
//! target and the device-dependent bitmap are then dropped and rebuilt
//! ONCE and the frame is retried; without that the preview stayed dead for
//! the rest of the process.
//!
//! ONE WINDOW OWNS THE GESTURE: the window proc acts only when `st.top`
//! is the window the message arrived for (and only arms on the window the
//! subclass was installed for). A second toplevel in the same process, or
//! a direct `resize_arm` on another window, can never be drawn into the
//! wrong window's preview.
//!
//! REFUSALS ARE ALWAYS 0 AND NOTHING PANICS: every entry point validates its
//! arguments first, every COM call is checked against S_OK (an unsupported
//! machine - no d2d1.dll, no DirectWrite, a failed capture - simply leaves
//! the helper idle and Tk resizes normally), and the crate is
//! `panic = "abort"` so no unwind may cross the FFI boundary.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, Ordering};
use std::sync::Mutex;

// --- Win32 ------------------------------------------------------------------

type HWND = *mut c_void;
type HDC = *mut c_void;
type HGDIOBJ = *mut c_void;
type HBITMAP = *mut c_void;
type HMODULE = *mut c_void;
type HANDLE = *mut c_void;

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

// PrintWindow flags (winuser.h)
const PW_RENDERFULLCONTENT: u32 = 0x0000_0002;
const PW_CLIENTONLY: u32 = 0x0000_0001;
// ShowWindow (winuser.h)
const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
// SetWindowPos flags (winuser.h)
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const SWP_FRAMECHANGED: u32 = 0x0020;
// RedrawWindow flags (winuser.h)
const RDW_INVALIDATE: u32 = 0x0001;
const RDW_ERASE: u32 = 0x0004;
const RDW_UPDATENOW: u32 = 0x0100;
const RDW_ALLCHILDREN: u32 = 0x0080;

#[link(name = "user32")]
extern "system" {
    fn GetClientRect(hwnd: HWND, rect: *mut Rect) -> i32;
    fn PrintWindow(hwnd: HWND, hdc: HDC, flags: u32) -> i32;
    fn ShowWindow(hwnd: HWND, cmd: i32) -> i32;
    fn SetWindowPos(
        hwnd: HWND,
        after: HWND,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    fn RedrawWindow(hwnd: HWND, rect: *const Rect, rgn: *mut c_void, flags: u32) -> i32;
    fn IsWindow(hwnd: HWND) -> i32;
    fn GetWindowRect(hwnd: HWND, rect: *mut Rect) -> i32;
    fn GetCapture() -> HWND;
    fn SetWindowLongPtrW(hwnd: HWND, index: i32, value: isize) -> isize;
    fn CallWindowProcW(prev: isize, hwnd: HWND, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DefWindowProcW(hwnd: HWND, msg: u32, wparam: usize, lparam: isize) -> isize;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn SetLastError(err: u32);
}

// The window-proc messages the native subclass acts on (measured against
// real Tk: the toplevel never sees WM_SIZE during a drag - the size arrives
// as WM_WINDOWPOSCHANGED, which is the message that must be swallowed).
const WM_SIZE: u32 = 0x0005;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_WINDOWPOSCHANGED: u32 = 0x0047;
const WM_NCDESTROY: u32 = 0x0082;
const WM_ENTERSIZEMOVE: u32 = 0x0231;
const WM_EXITSIZEMOVE: u32 = 0x0232;
const GWLP_WNDPROC: i32 = -4;

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(hdc: HDC) -> HDC;
    fn CreateDIBSection(
        hdc: HDC,
        bmi: *const BitmapInfoHeader,
        usage: u32,
        bits: *mut *mut c_void,
        section: HANDLE,
        offset: u32,
    ) -> HBITMAP;
    fn SelectObject(hdc: HDC, obj: HGDIOBJ) -> HGDIOBJ;
    fn DeleteObject(obj: HGDIOBJ) -> i32;
    fn DeleteDC(hdc: HDC) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> HMODULE;
    fn FreeLibrary(module: HMODULE) -> i32;
    fn GetProcAddress(module: HMODULE, name: *const u8) -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> HMODULE;
}

// --- COM / D2D / DirectWrite ------------------------------------------------

type HRESULT = i32;
const S_OK: HRESULT = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

/// Build a GUID from its canonical text form at compile time (no runtime
/// parser, no allocation): "06152247-6f50-465a-9245-118bfd3b6007".
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    Guid { d1: a, d2: b, d3: c, d4: d }
}

// IID_ID2D1Factory, IID_IDWriteFactory and IID_ID2D1RenderTarget, from the
// SDK headers (d2d1.h / dwrite.h). These are the only GUIDs this module
// needs.
const IID_ID2D1_FACTORY: Guid = guid(0x06152247, 0x6f50, 0x465a, [0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07]);
const IID_IDWRITE_FACTORY: Guid = guid(0xb859ee5a, 0xd838, 0x4b5b, [0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48]);

#[repr(C)]
#[derive(Clone, Copy)]
struct SizeU {
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PixelFormat {
    format: u32,
    alpha_mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RenderTargetProperties {
    ty: u32,
    pixel_format: PixelFormat,
    dpi_x: f32,
    dpi_y: f32,
    usage: u32,
    min_level: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HwndRenderTargetProperties {
    hwnd: *mut c_void,
    pixel_size: SizeU,
    present_options: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BitmapProperties {
    pixel_format: PixelFormat,
    dpi_x: f32,
    dpi_y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ColorF {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RectF {
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
}

/// D2D1_ROUNDED_RECT: a rectangle plus the two corner radii.
#[repr(C)]
#[derive(Clone, Copy)]
struct RoundedRect {
    rect: RectF,
    radius_x: f32,
    radius_y: f32,
}

// DXGI_FORMAT_B8G8R8A8_UNORM
const DXGI_FORMAT_B8G8R8A8_UNORM: u32 = 87;
// D2D1_ALPHA_MODE_IGNORE = 1
const D2D_ALPHA_IGNORE: u32 = 1;
// D2D1_PRESENT_OPTIONS_IMMEDIATELY = 2
const D2D_PRESENT_IMMEDIATELY: u32 = 2;
// The size badge's padding, font size and corner radius at 96 dpi (scaled by
// the window's dpi so it looks the same on a 150% laptop).
const BADGE_FONT_PX: f32 = 15.0;
const BADGE_PAD_X: f32 = 12.0;
const BADGE_PAD_Y: f32 = 8.0;
const BADGE_RADIUS: f32 = 7.0;
const BADGE_MARGIN: f32 = 12.0;

// D2DERR_RECREATE_TARGET: the device was lost (GPU reset, RDP reconnect,
// session lock). The render target and every device-dependent resource
// (the preview bitmap) must be dropped and rebuilt before drawing again.
const D2DERR_RECREATE_TARGET: HRESULT = 0x8899_000C_u32 as i32;
/// A non-S_OK HRESULT for "the pixel size did not take after Resize" (not a
/// device loss, just a refusal): E_FAIL.
const E_FAIL: HRESULT = 0x8000_4005_u32 as i32;

/// A COM object is a pointer to a pointer to a function-pointer table.
/// Reading slot `n` and calling it is how a COM call is made without a
/// header: `com_call!` below is the ONLY place that does it.
#[inline]
unsafe fn com_slot(obj: *mut c_void, n: usize) -> *const c_void {
    let table = *(obj as *const *const *const c_void);
    *table.add(n)
}

// THE VTABLE SLOTS. Verified against d2d1.h's STDMETHOD order (ID2D1Resource
// contributes slot 3 GetFactory, so ID2D1RenderTarget's first method is 4)
// AND against the live objects in a real Direct2D test (see the module docs).
const VT_RELEASE: usize = 2;

// ID2D1Factory
const VT_FACTORY_CREATE_HWND_RT: usize = 14;
// ID2D1RenderTarget (off-by-one against the PURE order in d2d1.h: +1)
const VT_RT_CREATE_BITMAP: usize = 4;
const VT_RT_CREATE_SOLID_COLOR_BRUSH: usize = 8;
const VT_RT_FILL_ROUNDED_RECT: usize = 19;
const VT_RT_DRAW_BITMAP: usize = 26;
const VT_RT_DRAW_TEXT: usize = 27;
const VT_RT_CLEAR: usize = 47;
const VT_RT_BEGIN_DRAW: usize = 48;
const VT_RT_END_DRAW: usize = 49;
// ID2D1HwndRenderTarget (continues ID2D1RenderTarget)
const VT_HWND_RT_RESIZE: usize = 58;
// ID2D1RenderTarget::GetPixelSize - used by rt_resize to VERIFY that the
// Resize took (a wrong Resize slot would otherwise silently draw nothing).
const VT_HWND_RT_GET_PIXEL_SIZE: usize = 54;
// IDWriteFactory
const VT_DWRITE_CREATE_TEXT_FORMAT: usize = 15;
// IDWriteTextFormat
const VT_TF_SET_TEXT_ALIGNMENT: usize = 3;
const VT_TF_SET_PARAGRAPH_ALIGNMENT: usize = 4;
const VT_TF_SET_WORD_WRAPPING: usize = 5;

type FnCreateHwndRenderTarget = unsafe extern "system" fn(
    *mut c_void,
    *const RenderTargetProperties,
    *const HwndRenderTargetProperties,
    *mut *mut c_void,
) -> HRESULT;
type FnCreateBitmap = unsafe extern "system" fn(
    *mut c_void,
    SizeU,
    *const c_void,
    u32,
    *const BitmapProperties,
    *mut *mut c_void,
) -> HRESULT;
type FnCreateSolidColorBrush = unsafe extern "system" fn(
    *mut c_void,
    *const ColorF,
    *const c_void,
    *mut *mut c_void,
) -> HRESULT;
type FnDrawBitmap = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *const RectF,
    f32,
    u32,
    *const RectF,
);
type FnDrawText = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    u32,
    *mut c_void,
    *const RectF,
    *mut c_void,
    u32,
    u32,
);
type FnFillRoundedRect =
    unsafe extern "system" fn(*mut c_void, *const RoundedRect, *mut c_void);
type FnClear = unsafe extern "system" fn(*mut c_void, *const ColorF);
type FnBeginDraw = unsafe extern "system" fn(*mut c_void);
type FnEndDraw = unsafe extern "system" fn(*mut c_void, *mut u64, *mut u64) -> HRESULT;
type FnResize = unsafe extern "system" fn(*mut c_void, *const SizeU) -> HRESULT;
type FnGetPixelSize = unsafe extern "system" fn(*mut c_void, *mut SizeU);
type FnCreateTextFormat = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    *const c_void,
    u32,
    u32,
    u32,
    f32,
    *const u16,
    *mut *mut c_void,
) -> HRESULT;
type FnSetEnum = unsafe extern "system" fn(*mut c_void, u32) -> HRESULT;
type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;

#[inline]
unsafe fn release(obj: *mut c_void) -> u32 {
    if obj.is_null() {
        return 0;
    }
    let f: FnRelease = std::mem::transmute(com_slot(obj, VT_RELEASE));
    f(obj)
}

// --- lazily loaded D2D / DirectWrite entry points ---------------------------

type FnD2D1CreateFactory = unsafe extern "system" fn(
    u32, // D2D1_FACTORY_TYPE
    *const Guid,
    *const c_void,
    *mut *mut c_void,
) -> HRESULT;
type FnDWriteCreateFactory = unsafe extern "system" fn(
    u32, // DWRITE_FACTORY_TYPE
    *const Guid,
    *mut *mut c_void,
) -> HRESULT;

/// Module handles + entry points, loaded once. Kept in an atomic so the
/// "available" answer is a single load with no lock on the hot path.
static LOAD_STATE: AtomicI32 = AtomicI32::new(0); // 0 unknown, 1 ok, -1 absent

// The DLL handles themselves are never freed while the process runs (the app
// is the only user and it lives as long as the window), so the pointers can
// live in a lock-guarded static.
static LIBS: Mutex<Libs> = Mutex::new(Libs::new());

struct Libs {
    d2d1: HMODULE,
    dwrite: HMODULE,
    create_factory: Option<FnD2D1CreateFactory>,
    create_dwrite_factory: Option<FnDWriteCreateFactory>,
}

impl Libs {
    const fn new() -> Self {
        Libs { d2d1: std::ptr::null_mut(), dwrite: std::ptr::null_mut(), create_factory: None, create_dwrite_factory: None }
    }
}

// SAFETY: the handles are process-lifetime module handles and COM pointers
// that are only ever used on the UI thread; the Mutex itself serialises
// every access, so moving the struct between threads is sound (there is no
// thread-local state in it).
unsafe impl Send for Libs {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The dpi of `hwnd` (96 when unknown). GetDpiForWindow is resolved at run
/// time so an older user32 (no export, pre-Win10 1607) still loads this DLL
/// and simply gets the 96-dpi badge.
unsafe fn window_dpi(hwnd: HWND) -> u32 {
    let m = GetModuleHandleW(wide("user32.dll").as_ptr());
    if m.is_null() {
        return 96;
    }
    let sym = b"GetDpiForWindow\0";
    let p = GetProcAddress(m, sym.as_ptr());
    if p.is_null() {
        return 96;
    }
    let f: unsafe extern "system" fn(HWND) -> u32 = std::mem::transmute(p);
    let d = f(hwnd);
    if !(48..=960).contains(&d) {
        96
    } else {
        d
    }
}

/// Load d2d1.dll and dwrite.dll and resolve their factory functions. Returns
/// true once (and remembers the answer for the life of the process: an OS
/// without DirectWrite stays without it for this session). Never panics.
fn load_libs() -> bool {
    match LOAD_STATE.load(Ordering::Acquire) {
        1 => return true,
        -1 => return false,
        _ => {}
    }
    let mut libs = match LIBS.lock() {
        Ok(g) => g,
        Err(_) => return false, // a poisoned lock: treat as absent, never unwrap
    };
    if !libs.d2d1.is_null() && !libs.dwrite.is_null() {
        LOAD_STATE.store(1, Ordering::Release);
        return true;
    }
    unsafe {
        if libs.d2d1.is_null() {
            libs.d2d1 = LoadLibraryW(wide("d2d1.dll").as_ptr());
        }
        if libs.dwrite.is_null() {
            libs.dwrite = LoadLibraryW(wide("dwrite.dll").as_ptr());
        }
        if libs.d2d1.is_null() || libs.dwrite.is_null() {
            if !libs.d2d1.is_null() {
                FreeLibrary(libs.d2d1);
                libs.d2d1 = std::ptr::null_mut();
            }
            if !libs.dwrite.is_null() {
                FreeLibrary(libs.dwrite);
                libs.dwrite = std::ptr::null_mut();
            }
            LOAD_STATE.store(-1, Ordering::Release);
            return false;
        }
        let p = GetProcAddress(libs.d2d1, b"D2D1CreateFactory\0".as_ptr());
        if !p.is_null() {
            libs.create_factory = Some(std::mem::transmute::<*mut c_void, FnD2D1CreateFactory>(p));
        }
        let q = GetProcAddress(libs.dwrite, b"DWriteCreateFactory\0".as_ptr());
        if !q.is_null() {
            libs.create_dwrite_factory =
                Some(std::mem::transmute::<*mut c_void, FnDWriteCreateFactory>(q));
        }
        if libs.create_factory.is_none() || libs.create_dwrite_factory.is_none() {
            // A DLL that loaded but does not export its factory is useless:
            // drop it again instead of keeping the module pinned for the
            // life of the process (the "loaded = ready" invariant must also
            // hold for the handles, not only for LOAD_STATE).
            libs.create_factory = None;
            libs.create_dwrite_factory = None;
            if !libs.d2d1.is_null() {
                FreeLibrary(libs.d2d1);
                libs.d2d1 = std::ptr::null_mut();
            }
            if !libs.dwrite.is_null() {
                FreeLibrary(libs.dwrite);
                libs.dwrite = std::ptr::null_mut();
            }
            LOAD_STATE.store(-1, Ordering::Release);
            return false;
        }
    }
    LOAD_STATE.store(1, Ordering::Release);
    true
}

// --- the gesture state ------------------------------------------------------

/// The state machine's public phase (mirrors HOOKIP_RESIZE_* in the header).
static PHASE: AtomicI32 = AtomicI32::new(0);
/// The current client size, guarded so a step from another thread cannot
/// interleave a half-updated state.
static STATE_LOCK: Mutex<State> = Mutex::new(State::new());

struct State {
    factory: *mut c_void,
    dwrite: *mut c_void,
    text_format: *mut c_void,
    brush: *mut c_void,
    /// The dark rounded badge behind the size label.
    badge_brush: *mut c_void,
    rt: *mut c_void,
    bitmap: *mut c_void,
    top: *mut c_void,
    child: *mut c_void,
    memdc: HDC,
    dib: HBITMAP,
    /// The bitmap that was in `memdc` before our DIB was selected into it;
    /// restored before the DIB is deleted (GDI will not delete a bitmap that
    /// is still selected into a DC).
    dib_old: HGDIOBJ,
    bits: *mut c_void,
    cap_w: u32,
    cap_h: u32,
    rt_w: u32,
    rt_h: u32,
    /// The window the render target is bound to (a D2D hwnd render target
    /// belongs to one HWND; a cached one must not be reused for another).
    rt_top: HWND,
    /// The last frame that was actually drawn: a WM_WINDOWPOSCHANGED with the
    /// SAME client size (a move, or the second half of a size message pair)
    /// needs no redraw - the surface already shows exactly that frame.
    drawn_w: u32,
    drawn_h: u32,
    /// The toplevel's dpi (96 on a 100% display); the badge is sized in
    /// pixels scaled by dpi/96.
    dpi: u32,
    /// The dpi the current text format was created for (0 = none yet).
    text_format_dpi: u32,
    /// True once a preview frame was drawn in THIS gesture: the surface
    /// shows our Direct2D frame and the Tk child is hidden. It is the
    /// single source of truth for "is a preview up" (the child handle may
    /// be null or already gone, so `child_hidden` alone cannot decide
    /// whether the final geometry must be replayed to Tk).
    previewed: bool,
    child_hidden: bool,

    // The window-proc subclass: the proc Tk installed before us, the
    // toplevel + Tk child it was installed for, and an EXPLICIT installed
    // flag. `old_proc == 0` can be a valid previous wndproc value (success
    // with GetLastError() == 0), so it must never double as "not installed"
    // - that made a second install recurse through our own proc, made
    // uninstall a no-op, and let the self-test tear down a live subclass.
    old_proc: isize,
    hook_installed: bool,
    hook_top: HWND,
    hook_child: HWND,
}

impl State {
    /// True when a subclass is recorded, even when the saved previous proc
    /// value is legitimately 0.
    fn subclass_live(&self) -> bool {
        self.hook_installed || self.old_proc != 0
    }

    const fn new() -> Self {
        State {
            factory: std::ptr::null_mut(),
            dwrite: std::ptr::null_mut(),
            text_format: std::ptr::null_mut(),
            brush: std::ptr::null_mut(),
            badge_brush: std::ptr::null_mut(),
            rt: std::ptr::null_mut(),
            bitmap: std::ptr::null_mut(),
            top: std::ptr::null_mut(),
            child: std::ptr::null_mut(),
            memdc: std::ptr::null_mut(),
            dib: std::ptr::null_mut(),
            dib_old: std::ptr::null_mut(),
            bits: std::ptr::null_mut(),
            cap_w: 0,
            cap_h: 0,
            rt_w: 0,
            rt_h: 0,
            rt_top: std::ptr::null_mut(),
            drawn_w: 0,
            drawn_h: 0,
            dpi: 96,
            text_format_dpi: 0,
            previewed: false,
            child_hidden: false,
            old_proc: 0,
            hook_installed: false,
            hook_top: std::ptr::null_mut(),
            hook_child: std::ptr::null_mut(),
        }
    }
}

// SAFETY: every pointer here is a COM/Win32 handle used only under the
// STATE_LOCK, from whichever thread calls the helper (the UI thread in the
// app). Nothing in the struct is thread-local, so a guarded move is sound.
unsafe impl Send for State {}

/// D2D1_FACTORY_TYPE_MULTI_THREADED (1). NOT single-threaded: the app warms
/// the render target on a worker thread (`_warm_resize_worker` ->
/// `hookip_resize_warm(top)`) while the window and the later preview frames
/// live on the Tk/UI thread, so the factory and its render target are
/// created and used from different threads (serialised by STATE_LOCK, never
/// concurrent). A multi-threaded factory is safe for that hand-off; the
/// single-threaded type is only valid when one thread touches it. The
/// per-frame calls are on the render target, not the factory, so this costs
/// nothing on the hot path (only CreateHwndRenderTarget, once per process).
const D2D_FACTORY_MULTI_THREADED: u32 = 1;
/// DWRITE_FACTORY_TYPE_SHARED.
const DWRITE_FACTORY_SHARED: u32 = 0;
/// DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_FONT_STYLE_NORMAL,
/// DWRITE_FONT_STRETCH_NORMAL - the size badge is a UI label, not a poster.
const DWRITE_WEIGHT_SEMI_BOLD: u32 = 600;
const DWRITE_STYLE_NORMAL: u32 = 0;
const DWRITE_STRETCH_NORMAL: u32 = 5;
/// DWRITE_TEXT_ALIGNMENT_TRAILING = 2 and DWRITE_PARAGRAPH_ALIGNMENT_CENTER = 1
const DWRITE_ALIGN_TRAILING: u32 = 2;
const DWRITE_ALIGN_PARA_CENTER: u32 = 1;
/// DWRITE_WORD_WRAPPING_NO_WRAP = 1: the badge is one line, always.
const DWRITE_WORD_WRAPPING_NO_WRAP: u32 = 1;

/// Create the two factories and the size-badge text format if they are not
/// there yet. Caller must hold the state lock. Returns true when usable.
unsafe fn ensure_factories(st: &mut State) -> bool {
    if !load_libs() {
        return false;
    }
    if st.factory.is_null() {
        let libs = match LIBS.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if let Some(f) = libs.create_factory {
            let mut p: *mut c_void = std::ptr::null_mut();
            let hr = f(D2D_FACTORY_MULTI_THREADED, &IID_ID2D1_FACTORY, std::ptr::null(), &mut p);
            if hr == S_OK && !p.is_null() {
                st.factory = p;
            }
        }
    }
    if st.factory.is_null() {
        return false;
    }
    if st.dwrite.is_null() {
        let libs = match LIBS.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        if let Some(f) = libs.create_dwrite_factory {
            let mut p: *mut c_void = std::ptr::null_mut();
            let hr = f(DWRITE_FACTORY_SHARED, &IID_IDWRITE_FACTORY, &mut p);
            if hr == S_OK && !p.is_null() {
                st.dwrite = p;
            }
        }
    }
    if st.dwrite.is_null() {
        return false;
    }
    if st.text_format.is_null() || st.text_format_dpi != st.dpi {
        if !st.text_format.is_null() {
            release(st.text_format);
            st.text_format = std::ptr::null_mut();
            st.text_format_dpi = 0;
        }
        let px = BADGE_FONT_PX * (if st.dpi >= 48 && st.dpi <= 960 { st.dpi as f32 / 96.0 } else { 1.0 });
        st.text_format = make_text_format(st.dwrite, px);
        if !st.text_format.is_null() {
            st.text_format_dpi = st.dpi;
        }
    }
    true
}

/// Factory for the size-badge text format (created once, rebuilt when the
/// window's dpi changes).
unsafe fn make_text_format(dwrite: *mut c_void, font_px: f32) -> *mut c_void {
    let fam = wide("Segoe UI");
    let loc = wide("en-us");
    let mut p: *mut c_void = std::ptr::null_mut();
    let f: FnCreateTextFormat = std::mem::transmute(com_slot(dwrite, VT_DWRITE_CREATE_TEXT_FORMAT));
    let hr = f(
        dwrite,
        fam.as_ptr(),
        std::ptr::null(),
        DWRITE_WEIGHT_SEMI_BOLD,
        DWRITE_STYLE_NORMAL,
        DWRITE_STRETCH_NORMAL,
        font_px,
        loc.as_ptr(),
        &mut p,
    );
    if hr != S_OK || p.is_null() {
        return std::ptr::null_mut();
    }
    let s1: FnSetEnum = std::mem::transmute(com_slot(p, VT_TF_SET_TEXT_ALIGNMENT));
    let _ = s1(p, DWRITE_ALIGN_TRAILING);
    let s2: FnSetEnum = std::mem::transmute(com_slot(p, VT_TF_SET_PARAGRAPH_ALIGNMENT));
    let _ = s2(p, DWRITE_ALIGN_PARA_CENTER);
    // One line, always: the default is WRAP, so a label wider than the text
    // rect would silently break into a second line inside the badge.
    let s3: FnSetEnum = std::mem::transmute(com_slot(p, VT_TF_SET_WORD_WRAPPING));
    let _ = s3(p, DWRITE_WORD_WRAPPING_NO_WRAP);
    p
}

/// Drop the device-dependent preview bitmap (built on the render target).
/// The captured DIB bits stay: a device-loss rebuild recreates the bitmap
/// from them without re-capturing the window.
unsafe fn release_bitmap(st: &mut State) {
    if !st.bitmap.is_null() {
        release(st.bitmap);
        st.bitmap = std::ptr::null_mut();
    }
}

/// Drop ONLY this gesture's capture (the preview bitmap, the DIB and its
/// DC). The render target and the factories STAY: the RT costs 170 ms to
/// build the first time in a process and ~0.3 ms to reuse, so releasing it
/// between gestures would put that 170 ms back on every drag.
unsafe fn drop_capture(st: &mut State) {
    release_bitmap(st);
    st.previewed = false;
    // Deselect the DIB from its DC before deleting it: GDI refuses to delete
    // a bitmap that is selected into a DC (the old order deleted the bitmap
    // first, which silently failed, and then destroyed the DC).
    if !st.memdc.is_null() {
        if !st.dib_old.is_null() {
            SelectObject(st.memdc, st.dib_old);
            st.dib_old = std::ptr::null_mut();
        }
        if !st.dib.is_null() {
            DeleteObject(st.dib);
            st.dib = std::ptr::null_mut();
        }
        DeleteDC(st.memdc);
        st.memdc = std::ptr::null_mut();
    } else if !st.dib.is_null() {
        DeleteObject(st.dib);
        st.dib = std::ptr::null_mut();
    }
    st.bits = std::ptr::null_mut();
    st.cap_w = 0;
    st.cap_h = 0;
    st.drawn_w = 0;
    st.drawn_h = 0;
}

/// Drop ONLY the render target and its two brushes (they are bound to one
/// HWND). The factories stay.
unsafe fn release_rt(st: &mut State) {
    if !st.rt.is_null() {
        release(st.rt);
        st.rt = std::ptr::null_mut();
    }
    if !st.brush.is_null() {
        release(st.brush);
        st.brush = std::ptr::null_mut();
    }
    if !st.badge_brush.is_null() {
        release(st.badge_brush);
        st.badge_brush = std::ptr::null_mut();
    }
    st.rt_w = 0;
    st.rt_h = 0;
    st.rt_top = std::ptr::null_mut();
}

/// Drop the gesture resources AND the render target (the app is closing or
/// `hookip_resize_release` was called). The factories stay - they are
/// rebuilt for free compared to the RT.
unsafe fn drop_gesture(st: &mut State) {
    drop_capture(st);
    release_rt(st);
}

/// Everything the helper owns. Called by hookip_resize_release and on
/// library unload; safe at any phase. Caller must NOT hold the lock.
unsafe fn release_all_locked(st: &mut State) {
    // Never leave the Tk child hidden: this can be called mid-gesture.
    if st.child_hidden && !st.child.is_null() && IsWindow(st.child) != 0 {
        ShowWindow(st.child, SW_SHOW);
    }
    drop_gesture(st);
    if !st.text_format.is_null() {
        release(st.text_format);
        st.text_format = std::ptr::null_mut();
    }
    st.text_format_dpi = 0;
    if !st.dwrite.is_null() {
        release(st.dwrite);
        st.dwrite = std::ptr::null_mut();
    }
    if !st.factory.is_null() {
        release(st.factory);
        st.factory = std::ptr::null_mut();
    }
    st.top = std::ptr::null_mut();
    st.child = std::ptr::null_mut();
    st.child_hidden = false;
    st.previewed = false;
    CAPTURE_SEEN.store(false, Ordering::Release);
    PHASE.store(0, Ordering::Release);
}

// --- the client area --------------------------------------------------------

fn client_size(hwnd: HWND) -> Option<(u32, u32)> {
    if hwnd.is_null() {
        return None;
    }
    let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    unsafe {
        if GetClientRect(hwnd, &mut r) == 0 {
            return None;
        }
    }
    let w = (r.right - r.left).max(0) as u32;
    let h = (r.bottom - r.top).max(0) as u32;
    // A 0x0 client is a minimized window: nothing to preview.
    if w <= 1 || h <= 1 {
        return None;
    }
    Some((w, h))
}

/// A sane upper bound on a preview size: a client area larger than this is
/// not a HookIP window (and would ask for a gigabyte DIB).
const MAX_PREVIEW_DIM: u32 = 16_384;

// --- capture ---------------------------------------------------------------

/// Capture the client area of `top` into the module DIB (PrintWindow with
/// PW_CLIENTONLY | PW_RENDERFULLCONTENT - measured 4-6 ms for an 820x680
/// client). Returns false when the capture failed (the caller then aborts
/// the armed preview and leaves Tk's resize alone).
unsafe fn capture(st: &mut State, w: u32, h: u32) -> bool {
    if st.memdc.is_null() || st.dib.is_null() || st.cap_w != w || st.cap_h != h {
        drop_gesture_dib_only(st);
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            return false;
        }
        let header = BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: w as i32,
            // negative height = top-down DIB, matching the D2D bitmap layout
            bi_height: -(h as i32),
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0, // BI_RGB
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let dib = CreateDIBSection(dc, &header, 0, &mut bits, std::ptr::null_mut(), 0);
        if dib.is_null() || bits.is_null() {
            if !dib.is_null() {
                DeleteObject(dib);
            }
            DeleteDC(dc);
            return false;
        }
        st.memdc = dc;
        st.dib = dib;
        st.bits = bits;
        st.cap_w = w;
        st.cap_h = h;
        // remember the previous bitmap so drop_capture can deselect it
        st.dib_old = SelectObject(st.memdc, st.dib);
    }
    let ok = PrintWindow(st.top, st.memdc, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
    ok != 0
}

unsafe fn drop_gesture_dib_only(st: &mut State) {
    if !st.memdc.is_null() {
        if !st.dib_old.is_null() {
            SelectObject(st.memdc, st.dib_old);
            st.dib_old = std::ptr::null_mut();
        }
        if !st.dib.is_null() {
            DeleteObject(st.dib);
            st.dib = std::ptr::null_mut();
        }
        DeleteDC(st.memdc);
        st.memdc = std::ptr::null_mut();
    } else if !st.dib.is_null() {
        DeleteObject(st.dib);
        st.dib = std::ptr::null_mut();
    }
    st.bits = std::ptr::null_mut();
    st.cap_w = 0;
    st.cap_h = 0;
}

// --- the render target -----------------------------------------------------

/// Create the D2D hwnd render target for `top` and its brushes if they are
/// not there yet. 170 ms the first time in a process (the D2D device comes
/// up), ~0.3 ms after. Caller must hold the lock.
unsafe fn ensure_render_target(st: &mut State) -> bool {
    // A D2D hwnd render target is bound to ONE window. A cached one whose
    // window is gone (a toplevel replaced in this process) or is a DIFFERENT
    // window must be dropped and rebuilt, or every frame would be presented
    // to a surface nobody sees.
    if !st.rt.is_null() && (st.rt_top != st.top || IsWindow(st.rt_top) == 0) {
        release_rt(st);
    }
    if !st.rt.is_null() {
        if st.brush.is_null() {
            st.brush = make_solid_brush(st.rt, ColorF { r: 0.93, g: 0.96, b: 1.0, a: 1.0 });
        }
        if st.badge_brush.is_null() {
            st.badge_brush = make_solid_brush(st.rt, ColorF { r: 0.045, g: 0.055, b: 0.08, a: 0.80 });
        }
        return true;
    }
    if st.factory.is_null() || st.top.is_null() {
        return false;
    }
    // dpi 96: one DIP = one client pixel, so the pixel sizes the OS reports
    // (GetClientRect) map 1:1 into the drawing calls on EVERY display scale.
    // The old 0.0 meant "desktop DPI", which stretched the preview to
    // 2/3 of the client on a 150% laptop.
    let rtp = RenderTargetProperties {
        ty: 0, // D2D1_RENDER_TARGET_TYPE_DEFAULT
        pixel_format: PixelFormat { format: DXGI_FORMAT_B8G8R8A8_UNORM, alpha_mode: D2D_ALPHA_IGNORE },
        dpi_x: 96.0,
        dpi_y: 96.0,
        usage: 0, // D2D1_RENDER_TARGET_USAGE_NONE
        min_level: 0,
    };
    // D2D1_PRESENT_OPTIONS_IMMEDIATELY (2): present without waiting for the
    // next v-sync, so the preview follows the pointer instead of trailing it
    // by up to one frame.
    let hp = HwndRenderTargetProperties {
        hwnd: st.top,
        pixel_size: SizeU { width: 0, height: 0 },
        present_options: D2D_PRESENT_IMMEDIATELY,
    };
    let f: FnCreateHwndRenderTarget =
        std::mem::transmute(com_slot(st.factory, VT_FACTORY_CREATE_HWND_RT));
    let mut rt: *mut c_void = std::ptr::null_mut();
    let hr = f(st.factory, &rtp, &hp, &mut rt);
    if hr != S_OK || rt.is_null() {
        return false;
    }
    st.rt = rt;
    st.rt_top = st.top;
    st.brush = make_solid_brush(rt, ColorF { r: 0.93, g: 0.96, b: 1.0, a: 1.0 });
    st.badge_brush = make_solid_brush(rt, ColorF { r: 0.045, g: 0.055, b: 0.08, a: 0.80 });
    true
}

/// A solid color brush on `rt`, or null on failure (the caller treats a
/// missing brush as "skip that part of the frame").
unsafe fn make_solid_brush(rt: *mut c_void, col: ColorF) -> *mut c_void {
    let mut br: *mut c_void = std::ptr::null_mut();
    let f: FnCreateSolidColorBrush =
        std::mem::transmute(com_slot(rt, VT_RT_CREATE_SOLID_COLOR_BRUSH));
    if f(rt, &col, std::ptr::null(), &mut br) != S_OK || br.is_null() {
        return std::ptr::null_mut();
    }
    br
}

/// Make the render target's pixel size match the window's client area.
/// Answers S_OK when the target now has that pixel size, D2DERR_RECREATE_TARGET
/// when the device was lost, E_FAIL for any other refusal. When the target
/// is null or already the right size the answer is S_OK/E_FAIL-free
/// (missing target = E_FAIL so the caller treats it as a failure).
unsafe fn rt_resize(st: &mut State, w: u32, h: u32) -> HRESULT {
    if st.rt.is_null() {
        return E_FAIL;
    }
    if st.rt_w == w && st.rt_h == h {
        return S_OK;
    }
    let sz = SizeU { width: w, height: h };
    let f: FnResize = std::mem::transmute(com_slot(st.rt, VT_HWND_RT_RESIZE));
    let hr = f(st.rt, &sz);
    if hr != S_OK {
        return hr;
    }
    // VERIFY the slot did what we think it did: reading the pixel size back
    // costs nothing and turns a wrong slot index into a refusal instead of a
    // silently blank preview.
    let g: FnGetPixelSize = std::mem::transmute(com_slot(st.rt, VT_HWND_RT_GET_PIXEL_SIZE));
    let mut got = SizeU { width: 0, height: 0 };
    g(st.rt, &mut got);
    if got.width != w || got.height != h {
        return E_FAIL;
    }
    st.rt_w = w;
    st.rt_h = h;
    S_OK
}

/// Build the preview bitmap from the captured DIB bits.
unsafe fn rebuild_bitmap(st: &mut State) -> bool {
    if !st.bitmap.is_null() {
        release(st.bitmap);
        st.bitmap = std::ptr::null_mut();
    }
    if st.rt.is_null() || st.bits.is_null() || st.cap_w == 0 || st.cap_h == 0 {
        return false;
    }
    let size = SizeU { width: st.cap_w, height: st.cap_h };
    let bp = BitmapProperties {
        pixel_format: PixelFormat { format: DXGI_FORMAT_B8G8R8A8_UNORM, alpha_mode: D2D_ALPHA_IGNORE },
        dpi_x: 96.0,
        dpi_y: 96.0,
    };
    let f: FnCreateBitmap = std::mem::transmute(com_slot(st.rt, VT_RT_CREATE_BITMAP));
    let mut bmp: *mut c_void = std::ptr::null_mut();
    let hr = f(st.rt, size, st.bits, st.cap_w * 4, &bp, &mut bmp);
    if hr != S_OK || bmp.is_null() {
        return false;
    }
    st.bitmap = bmp;
    true
}

/// The outcome of one preview frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FrameOutcome {
    /// The frame was presented.
    Ok,
    /// The D2D device was lost (D2DERR_RECREATE_TARGET): drop the render
    /// target and the device-dependent bitmap and retry once.
    Recreate,
    /// Any other failure: the caller shows the Tk child again and lets the
    /// message through to Tk.
    Failed,
}

/// Map an EndDraw / Resize HRESULT to the frame outcome.
fn outcome_of(hr: HRESULT) -> FrameOutcome {
    if hr == S_OK {
        FrameOutcome::Ok
    } else if hr == D2DERR_RECREATE_TARGET {
        FrameOutcome::Recreate
    } else {
        FrameOutcome::Failed
    }
}

/// One preview frame: stretch the captured bitmap over `w` x `h` client
/// pixels and draw the new size in a rounded dark badge in the bottom-left
/// corner with DirectWrite.
///
/// THE RENDERER'S DETAILS (each is a measured or SDK-verified choice):
///   * the RT is created with dpi 96, so one DIP = one client pixel on every
///     display scale; the frame below is laid out in client pixels and the
///     badge is scaled by the window's dpi/96 (measured: 96 dpi -> 1.0x,
///     144 dpi -> 1.5x);
///   * the RT is resized to the new size ONCE per new client size
///     (ID2D1HwndRenderTarget::Resize, verified with GetPixelSize); a repeat
///     of the same size is skipped by the caller (step_locked);
///   * the frame is BeginDraw + Clear + DrawBitmap(linear) + badge fill +
///     DrawText + EndDraw = ~0.35 ms at 820x680;
///   * no heap allocation per frame: the label is formatted into a stack
///     [u16; 32];
///   * the RT and the factories are built ONCE per process (the warm path)
///     and reused by every gesture - releasing them between gestures puts
///     the 170 ms device bring-up back on the next drag;
///   * EndDraw (or Resize) answering D2DERR_RECREATE_TARGET is reported as
///     FrameOutcome::Recreate so step_locked rebuilds the device once.
unsafe fn draw_frame(st: &mut State, w: u32, h: u32) -> FrameOutcome {
    if st.rt.is_null() || st.bitmap.is_null() || w <= 1 || h <= 1 {
        return FrameOutcome::Failed;
    }
    let hr = rt_resize(st, w, h);
    if hr != S_OK {
        return outcome_of(hr);
    }
    let begin: FnBeginDraw = std::mem::transmute(com_slot(st.rt, VT_RT_BEGIN_DRAW));
    begin(st.rt);
    let clear: FnClear = std::mem::transmute(com_slot(st.rt, VT_RT_CLEAR));
    let bg = ColorF { r: 0.07, g: 0.08, b: 0.11, a: 1.0 };
    clear(st.rt, &bg);
    let dst = RectF { left: 0.0, top: 0.0, right: w as f32, bottom: h as f32 };
    let draw: FnDrawBitmap = std::mem::transmute(com_slot(st.rt, VT_RT_DRAW_BITMAP));
    // D2D1_INTERPOLATION_MODE_LINEAR = 1: the stretched preview stays soft
    // rather than nearest-neighbour jagged.
    draw(st.rt, st.bitmap, &dst, 1.0, 1, std::ptr::null());
    if st.text_format.is_null() || st.brush.is_null() {
        let end: FnEndDraw = std::mem::transmute(com_slot(st.rt, VT_RT_END_DRAW));
        return outcome_of(end(st.rt, std::ptr::null_mut(), std::ptr::null_mut()));
    }
    // "820 x 684" - the multiplication sign U+00D7 reads better than x.
    // Stack buffer: no heap allocation per frame (a drag is 60 frames/s).
    let mut buf = [0u16; 32];
    let n = format_size_label(w, h, &mut buf);
    let scale = if st.dpi >= 48 && st.dpi <= 960 { st.dpi as f32 / 96.0 } else { 1.0 };
    // The badge box: measured from the text format's nominal metrics (15 px
    // Segoe UI SemiBold -> ~20 px line, ~9 px per digit, ~8 px for the sign).
    let font_px = BADGE_FONT_PX * scale;
    let text_w = (n as f32) * font_px * 0.56;
    let text_h = font_px * 1.33;
    let pad_x = BADGE_PAD_X * scale;
    let pad_y = BADGE_PAD_Y * scale;
    let margin = BADGE_MARGIN * scale;
    let bw = text_w + pad_x * 2.0;
    let bh = text_h + pad_y * 2.0;
    let bx = margin;
    let by = (h as f32 - margin - bh).max(0.0);
    let badge = RoundedRect {
        rect: RectF { left: bx, top: by, right: bx + bw, bottom: by + bh },
        radius_x: BADGE_RADIUS * scale,
        radius_y: BADGE_RADIUS * scale,
    };
    if !st.badge_brush.is_null() {
        let fill: FnFillRoundedRect =
            std::mem::transmute(com_slot(st.rt, VT_RT_FILL_ROUNDED_RECT));
        fill(st.rt, &badge, st.badge_brush);
    }
    // The text rect is the badge's inner box; the text format is centered
    // vertically and trailing-aligned (set at creation), so the label sits
    // in the badge's right padding.
    let text_rect = RectF {
        left: bx + pad_x * 0.5,
        top: by,
        right: bx + bw - pad_x * 0.5,
        bottom: by + bh,
    };
    let text: FnDrawText = std::mem::transmute(com_slot(st.rt, VT_RT_DRAW_TEXT));
    text(st.rt, buf.as_ptr(), n as u32, st.text_format, &text_rect, st.brush, 0, 0);
    let end: FnEndDraw = std::mem::transmute(com_slot(st.rt, VT_RT_END_DRAW));
    outcome_of(end(st.rt, std::ptr::null_mut(), std::ptr::null_mut()))
}

/// True when a size message for `w` x `h` needs NO new frame because the
/// surface already shows exactly that size.
///
/// Before the first preview frame of a gesture the window shows Tk's own
/// live content at the size that was captured at arm time (`cap_w` x
/// `cap_h`), so a MOVE drag - which repeats the same client size on every
/// mouse move - matches the capture and is a no-op: the child is NOT
/// hidden, no frame is drawn, and Tk does no relayout. Once a preview is
/// up (`previewed`), the last drawn frame (`drawn_w` x `drawn_h`) is what
/// is on screen, and a repeated size for that frame is the skip path.
fn onscreen_matches(
    previewed: bool,
    drawn_w: u32,
    drawn_h: u32,
    cap_w: u32,
    cap_h: u32,
    w: u32,
    h: u32,
) -> bool {
    if previewed {
        drawn_w != 0 && drawn_h != 0 && drawn_w == w && drawn_h == h
    } else {
        cap_w != 0 && cap_h != 0 && cap_w == w && cap_h == h
    }
}

/// Write "W × H" into `buf` (UTF-16) without allocating. Returns the length
/// in code units.
fn format_size_label(w: u32, h: u32, buf: &mut [u16; 32]) -> usize {
    let mut n = 0usize;
    n = push_u32(buf, n, w);
    if n < buf.len() {
        buf[n] = b' ' as u16;
        n += 1;
    }
    if n < buf.len() {
        buf[n] = 0x00d7; // U+00D7 MULTIPLICATION SIGN
        n += 1;
    }
    if n < buf.len() {
        buf[n] = b' ' as u16;
        n += 1;
    }
    push_u32(buf, n, h)
}

fn push_u32(buf: &mut [u16; 32], mut n: usize, mut v: u32) -> usize {
    let mut tmp = [0u16; 10];
    let mut k = 0usize;
    if v == 0 {
        if n < buf.len() {
            buf[n] = b'0' as u16;
            n += 1;
        }
        return n;
    }
    while v > 0 && k < tmp.len() {
        tmp[k] = (b'0' as u16) + (v % 10) as u16;
        v /= 10;
        k += 1;
    }
    while k > 0 {
        k -= 1;
        if n < buf.len() {
            buf[n] = tmp[k];
            n += 1;
        }
    }
    n
}

// --- the public entry points ------------------------------------------------

/// 1 when D2D1 + DirectWrite can be loaded on this machine.
#[no_mangle]
pub extern "C" fn hookip_resize_available() -> i32 {
    if load_libs() {
        1
    } else {
        0
    }
}

/// Warm the factories and - when `top_hwnd` is a real window - the Direct2D
/// render target. Called at app start so the 170 ms device bring-up does not
/// land inside the user's first drag (measured: the first arm is 187 ms with
/// a cold render target and 8 ms once it exists). `top_hwnd` may be null to
/// warm the factories only. Returns 1 when the helper is usable, 0
/// otherwise. Never panics.
#[no_mangle]
pub extern "C" fn hookip_resize_warm(top_hwnd: *mut c_void) -> i32 {
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe {
        if !ensure_factories(&mut st) {
            return 0;
        }
        // Bring the render target up now when a window is supplied - that is
        // the 170 ms part; the factories alone cost under a millisecond.
        // NEVER retarget an in-flight gesture: `top` is the window whose
        // preview is live and the RT is bound to it. Warm is called from a
        // deferred timer, so it may arrive after a drag already started.
        if !top_hwnd.is_null() && IsWindow(top_hwnd) != 0 && PHASE.load(Ordering::Acquire) == 0 {
            st.top = top_hwnd;
            let _ = ensure_render_target(&mut st);
        }
    }
    1
}

/// Arm the preview for the toplevel `top_hwnd` whose Tk child is
/// `child_hwnd`. Captures the client area and shows the preview layer over
/// it (hides the Tk child). Returns 1 when armed, 0 when this window cannot
/// be previewed (no D2D/DirectWrite, a failed capture, bad handles).
/// Caller must hold STATE_LOCK.
unsafe fn arm_locked(st: &mut State, top_hwnd: HWND, child_hwnd: HWND) -> i32 {
    // A REFUSED ARM MUST LEAVE THE HELPER IDLE. A previous gesture whose
    // WM_EXITSIZEMOVE never arrived can leave PHASE at 2; an arm that then
    // fails (bad window, failed capture) used to keep that stale phase, so
    // the app's `_gesture_live()` stayed True for the rest of the session
    // and every heavy pass was deferred. Every success below stores 1;
    // every refusal now answers 0 = idle (the app keeps Tk's own resize).
    PHASE.store(0, Ordering::Release);
    // A previous gesture that never saw WM_EXITSIZEMOVE (a lost exit) may
    // have left the Tk child hidden: put it back FIRST, before any refusal
    // path can return - every refused arm must leave Tk visible and idle
    // (the new gesture will hide it again only when it actually previews).
    if st.child_hidden {
        if !st.child.is_null() && IsWindow(st.child) != 0 {
            ShowWindow(st.child, SW_SHOW);
        }
        st.child_hidden = false;
    }
    st.previewed = false;
    if top_hwnd.is_null() {
        return 0;
    }
    if IsWindow(top_hwnd) == 0 {
        return 0;
    }
    // Read the dpi FIRST: ensure_factories creates the badge font at the
    // current dpi (a window dragged to a 150% monitor gets a 1.5x badge).
    st.dpi = window_dpi(top_hwnd);
    if !ensure_factories(st) {
        return 0;
    }
    // A second arm without an end (a lost WM_EXITSIZEMOVE - a
    // single-message gesture that never fired enter) must not leak the
    // previous DIB/bitmap. The render target is NOT touched here: it is
    // the 170 ms part and is reused by every gesture.
    drop_capture(st);
    st.top = top_hwnd;
    st.child = child_hwnd;
    st.child_hidden = false;
    // A REAL modal loop sets the mouse capture on the toplevel right after
    // WM_ENTERSIZEMOVE (measured: not yet held at the enter message itself,
    // held on the very first size message and until the button is released).
    // A synthetic PostMessage gesture never holds it. Recording it lets the
    // window proc tell "the loop ended without WM_EXITSIZEMOVE" from "no
    // real loop ever existed".
    CAPTURE_SEEN.store(GetCapture() == top_hwnd, Ordering::Release);
    let (w, h) = match client_size(top_hwnd) {
        Some(v) => v,
        None => return 0,
    };
    if w > MAX_PREVIEW_DIM || h > MAX_PREVIEW_DIM {
        return 0;
    }
    if !ensure_render_target(st) {
        return 0;
    }
    if !capture(st, w, h) {
        drop_capture(st);
        return 0;
    }
    if !rebuild_bitmap(st) {
        drop_capture(st);
        return 0;
    }
    // THE TK CHILD IS NOT HIDDEN YET (it is hidden at the first drawn frame,
    // see step_locked). A click on the title bar or a MOVE
    // drag never changes the client size, so it never needs the preview at
    // all - and hiding the child at arm made every click flip the window
    // into the captured bitmap and replay a full Tk relayout at the end.
    // The hide happens at the first drawn frame (step_locked), so a move
    // drag costs Tk ZERO work (the same-size step swallows the message and
    // the window keeps showing its own live content) and a click costs
    // nothing at all.
    PHASE.store(1, Ordering::Release);
    1
}

/// Draw one preview frame for the client size `w` x `h`. Returns 1 when
/// drawn (the caller must then suppress the message from Tk), 0 on refusal.
/// Caller must hold STATE_LOCK.
unsafe fn step_locked(st: &mut State, w: i32, h: i32) -> i32 {
    if w <= 1 || h <= 1 || w as u32 > MAX_PREVIEW_DIM || h as u32 > MAX_PREVIEW_DIM {
        return 0;
    }
    if st.rt.is_null() || st.bitmap.is_null() {
        return 0;
    }
    let uw = w as u32;
    let uh = h as u32;
    // SAME SIZE = SAME FRAME. A move drag (and the second half of a
    // WM_SIZE/WM_WINDOWPOSCHANGED pair) sends the size again with nothing
    // changed; the surface already shows exactly this size (Tk's live
    // content at the captured size, or the last drawn preview frame), so
    // skip the draw but still swallow the message (return 1: Tk must not
    // relayout). Before the first frame the phase stays ARMED (1): a move
    // drag is not a preview.
    if onscreen_matches(st.previewed, st.drawn_w, st.drawn_h, st.cap_w, st.cap_h, uw, uh) {
        if st.previewed {
            PHASE.store(2, Ordering::Release);
        }
        return 1;
    }
    // The FIRST preview frame of the gesture: hide the Tk child BEFORE the
    // draw, so the parent's surface (the D2D render target) is what the
    // frame lands on. Tk keeps reporting the window as viewable (measured),
    // so no Tk visibility check flips. A move drag never reaches this code.
    let first_frame = !st.previewed;
    if first_frame && !st.child_hidden && !st.child.is_null() && IsWindow(st.child) != 0 {
        ShowWindow(st.child, SW_HIDE);
        st.child_hidden = true;
    }
    let mut outcome = draw_frame(st, uw, uh);
    if outcome == FrameOutcome::Recreate {
        // The D2D device was lost (GPU reset, RDP reconnect, session lock):
        // drop the render target and the device-dependent bitmap, rebuild
        // both from the captured DIB, and retry this frame ONCE.
        release_rt(st);
        release_bitmap(st);
        outcome = if ensure_render_target(st) && rebuild_bitmap(st) {
            draw_frame(st, uw, uh)
        } else {
            FrameOutcome::Failed
        };
    }
    if outcome != FrameOutcome::Ok {
        // The draw failed: put the Tk child back and let the message reach
        // Tk (which resizes itself). This used to run only on the FIRST
        // frame: when a LATER frame failed (device lost twice, a D2D
        // refusal), the child stayed hidden while the returned 0 let Tk
        // relayout it - an invisible relayout until the gesture ended.
        // Restore it on ANY failed frame and forget the preview state so
        // the next good frame starts as a first frame, and end_locked knows
        // Tk already received this size (no geometry replay owed).
        if st.child_hidden {
            if !st.child.is_null() && IsWindow(st.child) != 0 {
                ShowWindow(st.child, SW_SHOW);
            }
            st.child_hidden = false;
        }
        if st.previewed {
            st.previewed = false;
            st.drawn_w = 0;
            st.drawn_h = 0;
        }
        return 0;
    }
    st.previewed = true;
    st.drawn_w = uw;
    st.drawn_h = uh;
    PHASE.store(2, Ordering::Release);
    1
}

/// Finish the gesture: show the Tk child again, resize the render target to
/// the final client size, and replay the final geometry to Tk ONCE. Returns
/// 1 when there was a gesture, 0 when idle. Caller must hold STATE_LOCK.
unsafe fn end_locked(st: &mut State) -> i32 {
    // NOTHING TO SETTLE WHEN IDLE: `top` may still name the window from
    // a warm-up or an earlier gesture, and replaying geometry to Tk out
    // of the blue would be a gratuitous relayout.
    if PHASE.load(Ordering::Acquire) == 0 {
        return 0;
    }
    PHASE.store(3, Ordering::Release);
    // A gesture that never drew a preview frame (a click on the title bar,
    // a move drag) never hid the Tk child and never told Tk to skip a size
    // change: there is nothing to replay. Only a real preview owes Tk the
    // final geometry - everything else would be a gratuitous relayout.
    // `previewed` (not `child_hidden`) is the answer: the child handle may
    // be null or already gone while the preview frames were still drawn,
    // and then Tk MUST still get the final geometry.
    let was_previewing = st.previewed;
    if st.child_hidden && !st.child.is_null() && IsWindow(st.child) != 0 {
        ShowWindow(st.child, SW_SHOW);
    }
    st.child_hidden = false;
    st.previewed = false;
    // The end of a gesture: the final geometry is known to the window
    // already (the OS resized it while we swallowed the messages); make
    // Tk read it now. SWP_FRAMECHANGED is what made Tk adopt the size in
    // the prototype - without it the replay was a no-op because the
    // rect was already what it claimed.
    if !st.top.is_null() && IsWindow(st.top) != 0 {
        if was_previewing {
            let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(st.top, &mut r) != 0 {
                SetWindowPos(
                    st.top,
                    std::ptr::null_mut(),
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
            if let Some((w, h)) = client_size(st.top) {
                let _ = rt_resize(st, w, h);
            }
            RedrawWindow(
                st.top,
                std::ptr::null(),
                std::ptr::null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW | RDW_ERASE,
            );
        }
    }
    // The captured bitmap is per-gesture (it is the OLD content); the
    // render target and factories stay for the next drag.
    drop_capture(st);
    CAPTURE_SEEN.store(false, Ordering::Release);
    PHASE.store(0, Ordering::Release);
    1
}

/// Arm the preview (public entry point; used by the subclass and by tests).
#[no_mangle]
pub extern "C" fn hookip_resize_arm(top_hwnd: *mut c_void, child_hwnd: *mut c_void) -> i32 {
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe { arm_locked(&mut st, top_hwnd, child_hwnd) }
}

/// Draw one preview frame for the client size `w` x `h`.
#[no_mangle]
pub extern "C" fn hookip_resize_step(w: i32, h: i32) -> i32 {
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe { step_locked(&mut st, w, h) }
}

/// Finish the gesture (see end_locked).
#[no_mangle]
pub extern "C" fn hookip_resize_end() -> i32 {
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe { end_locked(&mut st) }
}

// --- the window-proc subclass ---------------------------------------------
//
// WHY THE SUBCLASS IS HERE AND NOT A PYTHON ctypes CALLBACK. A ctypes WNDPROC
// puts a Python callback - and a ctypes GIL-state transition - on the stack
// while Windows dispatches. The work below (PrintWindow, ShowWindow,
// SetWindowPos) makes Tk run its own event handling, and Tk can invoke
// Python `after` callbacks from there. On CPython 3.15 a Python callback
// nested inside a ctypes callback aborts the whole process ("PyEval_
// RestoreThread: the function must be called with the GIL held ... the GIL
// is released"). Measured: a plain Tk window with ONE pending after() timer
// plus SetWindowPos(SWP_FRAMECHANGED) inside a ctypes WNDPROC killed the
// interpreter - and a real Tk app always has a timer pending. In Rust there
// is no Python on the stack: Tk's re-entry goes through Tcl's normal
// GILState path exactly like any other event.

/// The proc Tk installed before the subclass. Read WITHOUT the state lock
/// by the window proc (it runs during message dispatch, possibly re-entrant).
static OLD_PROC: AtomicIsize = AtomicIsize::new(0);

/// True once the real modal loop was seen holding the mouse capture on the
/// toplevel during this gesture (a real drag does; a synthetic PostMessage
/// gesture does not). Read without the state lock by the window proc, which
/// is the point: the message path stays lock-free while capture is held.
static CAPTURE_SEEN: AtomicBool = AtomicBool::new(false);

extern "system" fn resize_wndproc(hwnd: HWND, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe {
        // THE PROC TO CHAIN TO, READ BEFORE THE MATCH. WM_NCDESTROY clears
        // OLD_PROC (the subclass dies with the window); reading it AFTER
        // the match sent that one message to DefWindowProcW instead of
        // Tk's own proc, skipping Tk's window-destroy cleanup.
        let chain = OLD_PROC.load(Ordering::Acquire);
        // LOST-EXIT SAFETY NET. A real size/move loop holds the mouse
        // capture on the toplevel for the whole drag (measured: held on the
        // first size message through the release). If capture was seen
        // during this gesture and is gone now, the modal loop ended WITHOUT
        // a WM_EXITSIZEMOVE reaching us (a session lock, a desktop switch,
        // a modal dialog taking the loop). Without this the phase would stay
        // armed forever: the app's `_gesture_live` would defer every heavy
        // pass for the rest of the session and a size drag would leave the
        // Tk child hidden. Settle the gesture now and let the message
        // through normally.
        let phase = PHASE.load(Ordering::Acquire);
        if (phase == 1 || phase == 2)
            && msg != WM_EXITSIZEMOVE
            && msg != WM_NCDESTROY
        {
            // ONLY THE GESTURE'S OWN WINDOW: a direct `resize_arm` on another
            // window (or a second toplevel) must not have its capture state
            // or phase settled by THIS window's messages.
            if let Ok(mut st) = STATE_LOCK.try_lock() {
                if st.top == hwnd {
                    if GetCapture() == hwnd {
                        CAPTURE_SEEN.store(true, Ordering::Release);
                    } else if CAPTURE_SEEN.load(Ordering::Acquire) {
                        let _ = end_locked(&mut st);
                    }
                }
            }
        }
        match msg {
            WM_ENTERSIZEMOVE => {
                // Only the window the subclass was installed for may arm
                // (the Tk child handle belongs to that toplevel).
                if let Ok(mut st) = STATE_LOCK.try_lock() {
                    if st.hook_top == hwnd {
                        let child = st.hook_child;
                        let _ = arm_locked(&mut st, hwnd, child);
                    }
                }
            }
            WM_WINDOWPOSCHANGED | WM_SIZE => {
                // Only while a gesture is armed for THIS window: the preview
                // owns the frame.
                let phase = PHASE.load(Ordering::Acquire);
                if phase == 1 || phase == 2 {
                    if let Ok(mut st) = STATE_LOCK.try_lock() {
                        if st.top == hwnd {
                            if let Some((w, h)) = client_size(hwnd) {
                                if step_locked(&mut st, w as i32, h as i32) == 1 {
                                    return 0;      // swallowed: Tk never relayouts
                                }
                            }
                        }
                    }
                }
            }
            WM_EXITSIZEMOVE => {
                if let Ok(mut st) = STATE_LOCK.try_lock() {
                    if st.top == hwnd {
                        let _ = end_locked(&mut st);
                    }
                }
            }
            WM_ERASEBKGND => {
                // While the preview frame covers the whole client, a GDI
                // background erase would paint over the D2D swapchain frame
                // (measured in a standalone harness: the parent's erase after
                // the child was hidden wiped the preview). The preview frame
                // paints every pixel, so claim "erased" without painting -
                // only while the frame is really up for THIS window.
                if PHASE.load(Ordering::Acquire) == 2 {
                    if let Ok(st) = STATE_LOCK.try_lock() {
                        if st.top == hwnd {
                            if st.child_hidden {
                                return 1;
                            }
                        }
                    }
                }
            }
            WM_NCDESTROY => {
                // The window is being destroyed: forget the subclass (no
                // restore is possible or needed on a dying window) and drop
                // any gesture so the phase can never stay armed for a window
                // that no longer exists. NO window calls here (the window is
                // mid-destroy); the bitmap/DC are ours and safe to free.
                // OWNERSHIP: only the gesture's window drops the gesture, and
                // only the subclassed window forgets the subclass (a second
                // window with our proc must not unhook the real toplevel).
                let mut locked = false;
                if let Ok(mut st) = STATE_LOCK.try_lock() {
                    locked = true;
                    if st.top == hwnd {
                        st.top = std::ptr::null_mut();
                        st.child = std::ptr::null_mut();
                        st.child_hidden = false;
                        // drop the per-gesture capture AND the render target:
                        // a D2D hwnd render target belongs to the dying window
                        drop_gesture(&mut st);
                        PHASE.store(0, Ordering::Release);
                        CAPTURE_SEEN.store(false, Ordering::Release);
                    }
                    if st.hook_top == hwnd {
                        st.old_proc = 0;
                        st.hook_installed = false;
                        st.hook_top = std::ptr::null_mut();
                        st.hook_child = std::ptr::null_mut();
                        OLD_PROC.store(0, Ordering::Release);
                    }
                }
                if !locked {
                    // The state lock was held elsewhere during a destroy: at
                    // least never leave the phase armed for a dead window.
                    PHASE.store(0, Ordering::Release);
                    CAPTURE_SEEN.store(false, Ordering::Release);
                }
            }
            _ => {}
        }
        if chain != 0 {
            CallWindowProcW(chain, hwnd, msg, wparam, lparam)
        } else {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }
}

/// Subclass the toplevel `top_hwnd` (whose Tk child is `child_hwnd`) with
/// the native window proc above. Returns 1 when installed, 0 on refusal
/// (bad handle, already installed on another window). Installing twice on
/// the same window answers 1.
#[no_mangle]
pub extern "C" fn hookip_resize_install(top_hwnd: *mut c_void, child_hwnd: *mut c_void) -> i32 {
    if top_hwnd.is_null() {
        return 0;
    }
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe {
        if IsWindow(top_hwnd) == 0 {
            return 0;
        }
        // A recorded subclass whose window is already gone (destroyed while
        // the state lock was busy, or the proc was restored by someone else)
        // must not block a NEW window from ever installing: forget the stale
        // record when the window no longer exists.
        if st.hook_installed
            && (st.hook_top.is_null() || IsWindow(st.hook_top) == 0)
        {
            st.old_proc = 0;
            st.hook_installed = false;
            st.hook_top = std::ptr::null_mut();
            st.hook_child = std::ptr::null_mut();
            OLD_PROC.store(0, Ordering::Release);
        }
        if st.hook_installed {
            return if st.hook_top == top_hwnd { 1 } else { 0 };
        }
        let proc_ptr = resize_wndproc as *const () as isize;
        // old == 0 is a valid previous proc value: distinguish failure from
        // it with the last-error slot, exactly like the C++ reference
        // (SetLastError(0) + old == 0 && GetLastError() != 0 -> refusal).
        SetLastError(0);
        let old = SetWindowLongPtrW(top_hwnd, GWLP_WNDPROC, proc_ptr);
        if old == 0 && GetLastError() != 0 {
            return 0;
        }
        st.old_proc = old;
        st.hook_installed = true;
        st.hook_top = top_hwnd;
        st.hook_child = child_hwnd;
        OLD_PROC.store(old, Ordering::Release);
    }
    1
}

/// Undo hookip_resize_install: settle any gesture in flight and restore the
/// proc Tk installed. Returns 1 when a subclass was removed, 0 when none.
#[no_mangle]
pub extern "C" fn hookip_resize_uninstall() -> i32 {
    let mut st = match STATE_LOCK.lock() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    unsafe {
        let _ = end_locked(&mut st);
        if !st.hook_installed {
            return 0;
        }
        let old = st.old_proc;
        let top = st.hook_top;
        // Restore Tk's proc BEFORE clearing the old-proc record: a message
        // re-entering the subclass during restore must still chain to Tk
        // (DefWindowProcW fallback is only for a missing chain). Matches
        // the C++ reference's order; the explicit installed flag lets this
        // restore a valid previous proc value of 0 as well.
        if !top.is_null() && IsWindow(top) != 0 {
            SetWindowLongPtrW(top, GWLP_WNDPROC, old);
        }
        st.old_proc = 0;
        st.hook_installed = false;
        st.hook_top = std::ptr::null_mut();
        st.hook_child = std::ptr::null_mut();
        OLD_PROC.store(0, Ordering::Release);
    }
    1
}

/// True when a live window subclass is installed or a gesture is in flight.
/// The in-DLL self-test must not tear down either to exercise the refusal
/// contract: it runs those destructive checks only when this is false.
pub(crate) fn selftest_live_state() -> bool {
    if PHASE.load(Ordering::Acquire) != 0 {
        return true;
    }
    match STATE_LOCK.try_lock() {
        Ok(st) => st.subclass_live(),
        // Lock busy means a call is mutating the subclass/gesture state:
        // conservatively report live so the self-test does not tear it down.
        Err(_) => true,
    }
}

/// 0 idle / 1 armed / 2 preview / 3 settling.
#[no_mangle]
pub extern "C" fn hookip_resize_phase() -> i32 {
    PHASE.load(Ordering::Acquire)
}

/// Drop every cached resource. Safe at any time; the next arm rebuilds.
#[no_mangle]
pub extern "C" fn hookip_resize_release() {
    if let Ok(mut st) = STATE_LOCK.lock() {
        unsafe { release_all_locked(&mut st) };
    }
}

// The state lock is held only for the length of one call; the module never
// takes two locks at once (LIBS is only locked inside ensure_factories, which
// holds STATE_LOCK - that order, never the reverse).

#[cfg(test)]
mod tests {
    use super::*;

    /// THE VTABLE INDICES ARE THE ABI. A wrong one is an access violation in
    /// the host, so they are pinned here as literals from the SDK headers'
    /// STDMETHOD order: ID2D1Resource contributes slot 3 (GetFactory), so
    /// the render target's own method list starts at 4.
    #[test]
    fn vtable_indices_match_the_sdk_order() {
        assert_eq!(VT_FACTORY_CREATE_HWND_RT, 14);
        assert_eq!(VT_RT_CREATE_BITMAP, 4);
        assert_eq!(VT_RT_CREATE_SOLID_COLOR_BRUSH, 8);
        assert_eq!(VT_RT_FILL_ROUNDED_RECT, 19);
        assert_eq!(VT_RT_DRAW_BITMAP, 26);
        assert_eq!(VT_RT_DRAW_TEXT, 27);
        assert_eq!(VT_RT_CLEAR, 47);
        assert_eq!(VT_RT_BEGIN_DRAW, 48);
        assert_eq!(VT_RT_END_DRAW, 49);
        assert_eq!(VT_HWND_RT_GET_PIXEL_SIZE, 54);
        assert_eq!(VT_HWND_RT_RESIZE, 58);
        assert_eq!(VT_DWRITE_CREATE_TEXT_FORMAT, 15);
        assert_eq!(VT_TF_SET_TEXT_ALIGNMENT, 3);
        assert_eq!(VT_TF_SET_PARAGRAPH_ALIGNMENT, 4);
        assert_eq!(VT_TF_SET_WORD_WRAPPING, 5);
        assert_eq!(VT_RELEASE, 2);
        // DWRITE_WORD_WRAPPING_NO_WRAP is 1 in dwrite.h (WRAP = 0, NO_WRAP
        // = 1, CHARACTER = 2).
        assert_eq!(DWRITE_WORD_WRAPPING_NO_WRAP, 1);
    }

    #[test]
    fn recreate_target_is_recognised_as_its_own_outcome() {
        // D2DERR_RECREATE_TARGET (0x8899000C): the device was lost and the
        // render target + bitmap must be rebuilt, not treated as a generic
        // failure (which left the preview dead for the rest of the process).
        assert_eq!(D2DERR_RECREATE_TARGET, 0x8899_000C_u32 as i32);
        assert_ne!(D2DERR_RECREATE_TARGET, S_OK);
        assert_eq!(outcome_of(S_OK), FrameOutcome::Ok);
        assert_eq!(outcome_of(D2DERR_RECREATE_TARGET), FrameOutcome::Recreate);
        assert_eq!(outcome_of(E_FAIL), FrameOutcome::Failed);
        assert_eq!(outcome_of(-1), FrameOutcome::Failed);
    }

    #[test]
    fn a_move_step_matches_the_capture_before_any_preview() {
        // Before the first preview frame the window shows Tk's live content
        // at the captured size: a same-size message (a move drag) must be a
        // no-op, NOT the first preview frame (the old code compared against
        // drawn_w == 0 and so hid the child + drew on the very first move).
        assert!(onscreen_matches(false, 0, 0, 820, 684, 820, 684));
        assert!(!onscreen_matches(false, 0, 0, 820, 684, 800, 684));
        assert!(!onscreen_matches(false, 0, 0, 820, 684, 820, 640));
        // No capture yet (cap 0x0) never matches a real size.
        assert!(!onscreen_matches(false, 0, 0, 0, 0, 0, 0));
        // After a preview frame the LAST DRAWN size is what is on screen.
        assert!(onscreen_matches(true, 800, 684, 820, 684, 800, 684));
        assert!(!onscreen_matches(true, 800, 684, 820, 684, 820, 684));
        assert!(!onscreen_matches(true, 0, 0, 820, 684, 820, 684));
    }

    #[test]
    fn phase_starts_idle_and_available_is_a_bool_answer() {
        assert_eq!(hookip_resize_phase(), 0);
        let a = hookip_resize_available();
        assert!(a == 0 || a == 1);
        // the answer is constant for the life of the process
        assert_eq!(a, hookip_resize_available());
    }

    #[test]
    fn bad_arguments_are_refused_not_dereferenced() {
        // A null toplevel must be refused without touching anything.
        assert_eq!(hookip_resize_arm(std::ptr::null_mut(), std::ptr::null_mut()), 0);
        // A 1x1 or negative preview is refused.
        assert_eq!(hookip_resize_step(0, 0), 0);
        assert_eq!(hookip_resize_step(-5, 100), 0);
        assert_eq!(hookip_resize_step(1, 1), 0);
        assert_eq!(hookip_resize_step(MAX_PREVIEW_DIM as i32 + 1, 100), 0);
        // end() and release() are safe with nothing armed.
        let _ = hookip_resize_end();
        hookip_resize_release();
        assert_eq!(hookip_resize_phase(), 0);
    }

    #[test]
    fn arm_on_a_dead_handle_is_refused() {
        // 0x1234 is not a window: IsWindow says so and arm refuses before
        // touching any D2D object.
        let bogus = 0x1234usize as *mut c_void;
        assert_eq!(hookip_resize_arm(bogus, std::ptr::null_mut()), 0);
        assert_eq!(hookip_resize_phase(), 0);
    }

    #[test]
    fn release_is_idempotent() {
        hookip_resize_release();
        hookip_resize_release();
        assert_eq!(hookip_resize_phase(), 0);
    }

    #[test]
    fn label_formatter_writes_the_size_without_allocating() {
        let mut buf = [0u16; 32];
        let n = format_size_label(820, 684, &mut buf);
        let s: String = String::from_utf16(&buf[..n]).unwrap();
        assert_eq!(s, "820 \u{00d7} 684");
        let n0 = format_size_label(0, 5, &mut buf);
        let s0: String = String::from_utf16(&buf[..n0]).unwrap();
        assert_eq!(s0, "0 \u{00d7} 5");
        let n_big = format_size_label(16384, 16384, &mut buf);
        let big: String = String::from_utf16(&buf[..n_big]).unwrap();
        assert_eq!(big, "16384 \u{00d7} 16384");
    }

    #[test]
    fn installed_state_is_independent_of_old_proc_zero() {
        let mut st = State::new();
        assert!(!st.subclass_live());
        // The exact documented valid case: previous wndproc was 0.
        st.old_proc = 0;
        st.hook_installed = true;
        assert!(st.subclass_live());
        st.hook_installed = false;
        st.old_proc = 42;
        assert!(st.subclass_live());
        st.old_proc = 0;
        assert!(!st.subclass_live());
    }

    #[test]
    fn install_and_uninstall_refuse_without_a_window() {
        assert_eq!(hookip_resize_install(std::ptr::null_mut(), std::ptr::null_mut()), 0);
        let bogus = 0x1234usize as *mut c_void;
        assert_eq!(hookip_resize_install(bogus, std::ptr::null_mut()), 0);
        assert_eq!(hookip_resize_uninstall(), 0);
        assert_eq!(hookip_resize_phase(), 0);
    }
}
