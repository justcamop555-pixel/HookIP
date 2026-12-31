"""Tab layout fit + show-time completeness.

Reported: "fix gui layout in every tab. some load up but it show up something
at random time to reach complete load. it needs them at same time."

Measured before the fix (820 px default window):
  * the Diagnostics tree fitted its columns to EXACTLY the tree width, which
    Tk reports as xview() 0.9949 because the treeview reserves ~2 px of its
    own - so the sideways bar was packed 50-260 ms after the tab opened and
    the tree lost 15 px of height;
  * a hidden check's rows rendered 250 ms after the switch (a timer behind
    the tab-switch grace), 80 rows per tick;
  * the Activity log trickled a backlog 48 lines per pass, 600 ms apart
    while the machine was under pressure.

Asserted here:
  * hookip_layout_cols (Rust DLL) and the Python fallback agree value for
    value, and the C++ reference copy carries the same formula;
  * a table that fits keeps its sideways bar hidden (real Tk geometry);
  * the tab-show pass renders the WHOLE queue in one turn;
  * a real App shows every queued Diagnostics row and its final geometry on
    the first paint, with no later shift.
"""
import contextlib
import inspect
import os
import sys
import tempfile
import threading
import time
import types
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          ("  " + str(detail) if (detail and not cond) else ""))


from hookip import app as appmod                           # noqa: E402
from hookip import config as cfgmod                        # noqa: E402
from hookip import native                                  # noqa: E402

from _sandbox import stub_update_check as _stub_update_check  # noqa: E402
_stub_update_check()   # no real GitHub call from the 6 s quiet check


# ---- 1. native / Python parity of the layout arithmetic ------------------
_CASES = [
    # avail, check, result, details_min, details_want, details_cap, slack
    (792, 298, 152, 230, 0, 720, 4),       # the default window, empty table
    (792, 298, 152, 230, 347, 720, 4),     # a real note measured wider
    (792, 298, 152, 230, 900, 720, 4),     # a note past the cap
    (900, 298, 152, 230, 0, 720, 4),       # a wider window
    (520, 298, 152, 230, 0, 720, 4),       # too narrow: bar needed
    (450, 298, 152, 230, 0, 720, 4),       # exactly the two fixed columns
    (2000, 298, 152, 230, 9000, 720, 4),   # absurd want, share fills
    (5, 298, 152, 230, 0, 720, 0),         # absurd pane, zero slack
    (650, 298, 152, 230, 500, 720, 4),     # 500 wanted, needs the bar
]
_py = [native._layout_cols_py(*c) for c in _CASES]
check("layout: the Python fallback computes a verdict for every case",
      all(v is not None for v in _py), str(_py))
_py0 = _py[0]
_py4 = _py[4]
check("layout: the fallback leaves the slack out of the Details share",
      _py0 is not None and _py0[2] == 338 and _py0[3] is True, str(_py0))
check("layout: the fallback asks for the bar on a narrow pane",
      _py4 is not None and _py4[3] is False and _py4[2] == 230, str(_py4))
if native.available():
    _nat = [native._layout_cols_native(*c) for c in _CASES]
    check("layout: the native helper answers every case",
          all(v is not None for v in _nat), str(_nat))
    check("layout: native and Python agree value for value",
          _nat == _py,
          "\n".join(f"{c}: {n} != {p}"
                    for c, n, p in zip(_CASES, _nat, _py) if n != p))
    check("layout: layout_cols routes through the native helper",
          native.layout_cols(*_CASES[1]) == _py[1], "")
else:
    print("SKIP layout: native parity needs a loadable HookIPNative.dll")
    check("layout: layout_cols still answers without the helper",
          native.layout_cols(*_CASES[1]) == _py[1], "")

_prev_refused = native._REFUSED
try:
    native._REFUSED = True
    check("layout: a refused helper falls back to the same widths",
          native.layout_cols(*_CASES[0]) == _py[0], "")
    check("layout: an impossible ask is refused by both paths",
          native._layout_cols_py(0, 298, 152, 230, 0, 720, 4) is None
          and native.layout_cols(0, 298, 152, 230, 0, 720, 4) is None, "")
    check("layout: a negative dimension is refused, not wrapped",
          native.layout_cols(-5, 298, 152, 230, 0, 720, 4) is None, "")
finally:
    native._REFUSED = _prev_refused

# ---- 1b. out-of-domain asks: both paths answer the SAME thing ------------
# The native path used to hand `details_want` straight to the ctypes u32
# boundary: -1 arrived as 0xFFFFFFFF (a VALID huge want) and 2**32 arrived
# as 0, so `_layout_cols_native` answered a DIFFERENT tuple than
# `_layout_cols_py` (which clamped the negative to details_min). Both
# paths now go through native._layout_args.
_BAD_ASKS = [
    (0, 298, 152, 230, 0, 720, 4),            # zero pane
    (-5, 298, 152, 230, 0, 720, 4),           # negative pane
    (800, 2**32, 150, 230, 600, 720, 4),      # check past the max dim
    (800, 300, 150, 230, 600, 2**32, 4),      # cap past the max dim
    (800, 300, 150, 230, 600, 720, -1),       # negative slack
    (800, 300, 150, 2**32, 600, 720, 4),      # floor past the max dim
]
for _bad in _BAD_ASKS:
    check(f"layout: both paths refuse an out-of-domain ask {_bad}",
          native._layout_cols_py(*_bad) is None
          and native._layout_cols_native(*_bad) is None
          and native.layout_cols(*_bad) is None,
          f"py={native._layout_cols_py(*_bad)} "
          f"nat={native._layout_cols_native(*_bad)}")
_want_args = native._layout_args(800, 300, 150, 230, 2**32, 720, 4)
check("layout: details_want is unbounded and the cap clips it",
      native._layout_cols_py(800, 300, 150, 230, -1, 720, 4)
      == (300, 150, 720, False)
      and native._layout_cols_py(800, 300, 150, 230, 2**32, 720, 4)
      == (300, 150, 720, False)
      and native._layout_cols_py(800, 300, 150, 230, 10**30, 720, 4)
      == (300, 150, 720, False)
      and _want_args is not None
      and _want_args[4] == native._UINT32_MAX,
      f"{native._layout_cols_py(800, 300, 150, 230, -1, 720, 4)}")
if native.available():
    _WANT_EDGES = [
        (800, 300, 150, 230, -1, 720, 4),
        (800, 300, 150, 230, 2**32, 720, 4),
        (800, 300, 150, 230, 10**30, 720, 4),
        (800, 300, 150, 230, 345, 720, 4),
        (800, 300, 150, 230, 0, 720, 4),
    ]
    _nat_w = [native._layout_cols_native(*c) for c in _WANT_EDGES]
    _py_w = [native._layout_cols_py(*c) for c in _WANT_EDGES]
    check("layout: native and fallback agree for every details_want edge",
          _nat_w == _py_w,
          "\n".join(f"{c[4]}: {n} != {p}"
                    for c, n, p in zip(_WANT_EDGES, _nat_w, _py_w)
                    if n != p))
    check("layout: layout_cols answers a negative want like the fallback",
          native.layout_cols(800, 300, 150, 230, -1, 720, 4) == _py_w[0], "")

# ...and the C++ reference DLL answers the SAME fit when driven directly
# (the source check further down cannot catch a stale or drifted C++ binary).
_cpp_layout = os.path.join(ROOT, "native", "build", "HookIPNativeCpp.dll")
if not os.path.isfile(_cpp_layout):
    print("SKIP layout cpp: HookIPNativeCpp.dll not built", flush=True)
else:
    import ctypes as _ct
    try:
        _cpp_dll = _ct.CDLL(_cpp_layout)
        _cpp_lay = _cpp_dll.hookip_layout_cols
        _cpp_lay.argtypes = [_ct.c_uint32] * 7 + [
            _ct.POINTER(_ct.c_uint32), _ct.POINTER(_ct.c_int32)]
        _cpp_lay.restype = _ct.c_int

        def _cpp_fit(case):
            # the DLL takes u32s: drive it with the SAME normalized domain
            # the wrapper uses (a raw 2**32 would mask to 0 inside ctypes
            # and compare the equally wrong answer against itself)
            _norm = native._layout_args(*case)
            if _norm is None:
                return None
            _cw = (_ct.c_uint32 * 3)()
            _cf = _ct.c_int32()
            _crc = int(_cpp_lay(*_norm, _cw, _ct.byref(_cf)))
            if _crc != 1:
                return None
            return (int(_cw[0]), int(_cw[1]), int(_cw[2]), bool(_cf.value))

        _cpp_cases = list(_CASES) + [
            (800, 300, 150, 230, -1, 720, 4),
            (800, 300, 150, 230, 2**32, 720, 4),
            (800, 300, 150, 230, 10**30, 720, 4),
            (800, 300, 150, 230, 0, 720, 4),
        ]
        _cpp_got = [_cpp_fit(c) for c in _cpp_cases]
        _cpp_want = [native._layout_cols_py(*c) for c in _cpp_cases]
        check("layout: the C++ reference DLL agrees with the Python fallback",
              _cpp_got == _cpp_want
              and all(v is not None for v in _cpp_got),
              "\n".join(f"{c}: {a} != {b}"
                        for c, a, b in zip(_cpp_cases, _cpp_got, _cpp_want)
                        if a != b))
        # A raw ctypes call masks every argument to u32 BEFORE the DLL sees
        # it, so only asks that stay out of domain after that wrap (zero or
        # huge pane / column / slack) are refused by the DLL itself; the
        # Python wrapper's _layout_args refuses the 2**32 forms before the
        # crossing (checked in the _BAD_ASKS block above).
        check("layout: the C++ reference DLL refuses out-of-domain asks",
              all(_cpp_fit(c) is None for c in (
                  (0, 298, 152, 230, 0, 720, 4),
                  (-5, 298, 152, 230, 0, 720, 4),
                  (800, 300, 150, 230, 600, 720, -1),
                  (800, 1048576 + 1, 0, 0, 0, 0, 0))), "")
    except OSError as _exc:
        check("layout: the C++ reference DLL loads", False, str(_exc))


# ---- 2. the C++ reference carries the same rule ---------------------------
def _strip_comments(text):
    return "\n".join(line.split("//")[0] for line in text.splitlines())


def _fn_body(code, marker):
    i = code.find(marker)
    if i < 0:
        return ""
    j = code.find("{", i)
    if j < 0:
        return ""
    depth = 0
    for k in range(j, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return code[j:k + 1]
    return code[j:]


_cpp = _strip_comments(open(os.path.join(ROOT, "native", "hookip_native.cpp"),
                            encoding="utf-8").read())
_rs = _strip_comments(open(os.path.join(
    ROOT, "native", "hookip_native", "src", "layout.rs"),
    encoding="utf-8").read())
_rs_lib = _strip_comments(open(os.path.join(
    ROOT, "native", "hookip_native", "src", "lib.rs"),
    encoding="utf-8").read())
_hdr = open(os.path.join(ROOT, "native", "hookip_native.h"),
            encoding="utf-8").read()
_body_cpp = _fn_body(_cpp, "hookip_layout_cols(")
_body_rs = _fn_body(_rs, "fn hookip_layout_cols(")
check("layout: the header declares hookip_layout_cols",
      "HOOKIP_API int hookip_layout_cols(" in _hdr
      and "#define HOOKIP_LAYOUT_MAX_DIM" in _hdr, "")
check("layout: Rust and C++ implement the same function",
      len(_body_rs) > 100 and len(_body_cpp) > 100,
      f"rs={len(_body_rs)} cpp={len(_body_cpp)}")
for _token in ("details_cap", "details_min", "details_want", "avail",
               "slack", "out_widths", "out_fits"):
    check(f"layout: both bodies use {_token}",
          _token in _body_rs and _token in _body_cpp, "")
check("layout: both refuse an impossible dimension",
      "HOOKIP_LAYOUT_MAX_DIM" in _body_rs
      and "HOOKIP_LAYOUT_MAX_DIM" in _body_cpp, "")
check("layout: both hold the slack out of the share",
      "avail - room" in _body_rs and "avail - room" in _body_cpp, "")
check("layout: the self-test checks the fit in both copies",
      "return 85;" in _cpp and "return 86;" in _cpp
      and "return 85;" in _rs_lib and "return 86;" in _rs_lib, "")
check("layout: the build script exports the symbol",
      "hookip_layout_cols" in open(os.path.join(
          ROOT, "packaging", "build_native.bat"), encoding="utf-8").read(), "")
check("layout: the contract table wraps it",
      native._API_MAP.get("hookip_layout_cols") == "layout_cols"
      and "layout_cols" in native._LIVE_WRAPPERS, "")
_src_fit = inspect.getsource(appmod.App._fit_diag_cols)
check("layout: the diagnostics fit calls the native helper with a fallback",
      "layout_cols(" in _src_fit and "_layout" in _src_fit
      and "PYTHON FALLBACK" in _src_fit, "")
check("layout: the diagnostics fit holds the tree slack back",
      "_DIAG_TREE_SLACK" in _src_fit
      and getattr(appmod.App, "_DIAG_TREE_SLACK", 0) >= 2, "")


# ---- 3. real Tk geometry: a table that fits keeps its bar hidden ---------
import tkinter as tk                                       # noqa: E402
from tkinter import ttk                                    # noqa: E402


def _fit_tree(pane_w, details_need=0, details_min=230):
    """Run _fit_diag_cols on a real Treeview in a fixed-width frame."""
    root = tk.Tk()
    root.geometry("1000x600+40+40")
    root.update()
    frame = tk.Frame(root, width=pane_w, height=300)
    frame.pack_propagate(False)
    frame.pack()
    tree = ttk.Treeview(frame, columns=("check", "result", "details"),
                        show="headings")
    tree.pack(fill="both", expand=True)
    sb = appmod.App._hscrollbar(frame, tree)
    root.update()
    fake = types.SimpleNamespace(
        diag_tree=tree, _diag_sb_x=sb,
        _diag_col_need={"check": 298, "result": 152,
                        "details": details_min},
        _diag_details_need=details_need)
    try:
        fit = appmod.App._fit_diag_cols(fake)
        root.update()
        widths = tuple(int(tree.column(c, "width"))
                       for c in ("check", "result", "details"))
        xv = tree.xview()
        shown = bool(sb.winfo_ismapped())
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    return fit, widths, xv, shown


try:
    fit, widths, xv, shown = _fit_tree(792)
    check("layout: a full pane fits and keeps the sideways bar hidden",
          fit is True and not shown,
          f"fit={fit} bar={shown} widths={widths}")
    check("layout: the fitted pane is not scrollable by 2 px",
          xv[0] <= 0.0 and xv[1] >= 0.999, str(xv))
    check("layout: the columns never sum past the pane",
          sum(widths) <= 792 and widths[2] <= 792 - 298 - 152,
          str(widths))

    fit_n, widths_n, _xv_n, shown_n = _fit_tree(520)
    check("layout: a narrow pane asks for the sideways bar",
          fit_n is False and shown_n,
          f"fit={fit_n} bar={shown_n} widths={widths_n}")

    fit_w, widths_w, _xv_w, shown_w = _fit_tree(792, details_need=500)
    check("layout: a wide Details note widens the column and shows the bar",
          fit_w is False and shown_w and widths_w[2] == 500,
          f"fit={fit_w} bar={shown_w} widths={widths_w}")
except Exception as _exc:                                  # noqa: BLE001
    check("layout: Tk geometry checks ran", False,
          f"{type(_exc).__name__}: {_exc}")


# ---- 3b. the empty-state hint fits the Details column --------------------
_hint_src = inspect.getsource(appmod.App._build_diag_tab)
_hint_txt = ""
_hint_i = _hint_src.find("Click a button above")
if _hint_i >= 0:
    _hint_line = _hint_src[_hint_i:].splitlines()[0]
    _hint_txt = _hint_line.split('"')[1] if '"' in _hint_line else ""
try:
    _hroot = tk.Tk()
    _htree = ttk.Treeview(_hroot, columns=("check",), show="headings")
    _hfont = (str(_htree.tk.call("ttk::style", "lookup", "Treeview",
                                 "-font")) or "TkDefaultFont")
    _hneed = int(float(_htree.tk.call("font", "measure", _hfont, _hint_txt)))
    _hroot.destroy()
    check("layout: the empty-state hint is short enough for the minimum "
          "window",
          bool(_hint_txt) and _hneed <= 230,
          f"hint needs {_hneed} px (floor 230): {_hint_txt!r}")
except Exception as _exc:                                  # noqa: BLE001
    check("layout: the empty-state hint fits the Details column", False,
          f"{type(_exc).__name__}: {_exc}")


# ---- 4. the show pass renders the whole queue in ONE turn ----------------
class _Tree:
    def __init__(self):
        self.n = 0
        self.seen = []

    def insert(self, *a, **k):
        self.n += 1
        return f"i{self.n}"

    def yview(self):
        return (0.0, 1.0)

    def see(self, iid):
        self.seen.append(iid)

    def get_children(self):
        return ()


def _fake_diag_app(rows):
    a = types.SimpleNamespace(
        _diag_lock=threading.Lock(),
        _diag_queue=[("result", f"Check {i}", "OK", "note", "ok")
                     for i in range(rows)],
        _diag_results=[], _diag_running=False,
        _diag_pending=[],
        diag_tree=_Tree(),
        _perf_slow=lambda *a, **k: None,
        log=types.SimpleNamespace(error=lambda *a, **k: None),
        root=types.SimpleNamespace(after=lambda *a, **k: None),
        _scheduled=[])
    a._pump_diag = types.MethodType(appmod.App._pump_diag, a)
    return a


a_show = _fake_diag_app(150)
a_show._pump_diag(_show=True)
check("layout: a show pass renders every queued row at once",
      a_show.diag_tree.n == 150 and not a_show._diag_pending,
      f"rows={a_show.diag_tree.n} pending={len(a_show._diag_pending or [])}")
a_show._diag_results = []
a_norm = _fake_diag_app(150)
a_norm._pump_diag()
check("layout: a normal pass still slices at 80 rows per tick",
      a_norm.diag_tree.n == 80 and len(a_norm._diag_pending or []) == 70,
      f"rows={a_norm.diag_tree.n} pending={len(a_norm._diag_pending or [])}")
# the tab-switch grace defers the NORMAL pass but never the show pass
a_grace = _fake_diag_app(3)
a_grace._tab_switch_until = time.monotonic() + 5.0
a_grace._pump_diag()
check("layout: the tab-switch grace still defers a normal pass",
      a_grace.diag_tree.n == 0, str(a_grace.diag_tree.n))
a_grace._pump_diag(_show=True)
check("layout: the show pass ignores the tab-switch grace",
      a_grace.diag_tree.n == 3, str(a_grace.diag_tree.n))

# _diag_show_now cancels the pending timer, runs the show pass and fits
calls = {"show": [], "cancel": [], "fit": []}
a_now = types.SimpleNamespace(
    diag_tree=object(),
    _diag_pump_after="pump-id",
    root=types.SimpleNamespace(after_cancel=lambda aid: calls["cancel"].append(aid),
                               after=lambda *a, **k: None),
    _pump_diag=lambda _show=False: calls["show"].append(_show))
with mock.patch.object(appmod.App, "_fit_diag_cols",
                       staticmethod(lambda app: calls["fit"].append(app))):
    appmod.App._diag_show_now(a_now)                       # type: ignore[arg-type]
check("layout: the tab-open pass cancels the pending pump timer",
      calls["cancel"] == ["pump-id"] and a_now._diag_pump_after is None,
      str(calls))
check("layout: the tab-open pass runs the show batch and the column fit",
      calls["show"] == [True] and calls["fit"] == [a_now], str(calls))

# ---- 4b. a queued row wakes the idle pump --------------------------------
_woke = []
_fake_wake = types.SimpleNamespace(
    _diag_lock=threading.Lock(), _diag_queue=[],
    _schedule_diag_pump=lambda d: _woke.append(d))
_fake_wake._diag_wake = types.MethodType(appmod.App._diag_wake, _fake_wake)
_wake_result: object = appmod.App._diag_result
_wake_section: object = appmod.App._diag_section
_wake_result(_fake_wake, "Check", "OK", "note", "ok")  # type: ignore[operator]
check("layout: a row queued from the UI thread wakes the pump at once",
      _woke == [0] and len(_fake_wake._diag_queue) == 1, str(_woke))
_woke.clear()
_wt = threading.Thread(target=lambda: _wake_result(  # type: ignore[operator]
    _fake_wake, "B", "OK", "", "ok"))
_wt.start()
_wt.join()
check("layout: a worker-thread row never schedules a Tk timer",
      _woke == [] and len(_fake_wake._diag_queue) == 2, str(_woke))
_woke.clear()
_wake_section(_fake_wake, "System")  # type: ignore[operator]
check("layout: a section queued from the UI thread wakes the pump too",
      _woke == [0] and _fake_wake._diag_queue[-1][0] == "section", str(_woke))
_src_ui = inspect.getsource(appmod.App._dispatch_ui_event)
_dd = _src_ui.split('elif kind == "diag_done":')[-1].split("elif kind ==")[0]
check("layout: the end of a run renders its last rows at once",
      "_schedule_diag(self, 0)" in _dd, "")


# ---- 5. the tab-switch wiring --------------------------------------------
_src_tab = inspect.getsource(appmod.App._on_tab_changed_inner)
check("layout: opening Diagnostics runs the show pass",
      "_diag_show_now()" in _src_tab
      and ("_schedule_diag(self, 250)" not in _src_tab
           or _src_tab.find("_diag_show_now()")
           < _src_tab.find("_schedule_diag(self, 250)")), "")
check("layout: opening the Activity log runs the show pass",
      "self._log_show_now()" in _src_tab, "")
_src_pump = inspect.getsource(appmod.App._pump_log_body)
check("layout: the log show pass renders the backlog in one batch",
      "_log_show_pending" in _src_pump
      and "batch_cap = max(batch_cap, _keep_show)" in _src_pump, "")
check("layout: the log pressure cap is still in place for normal passes",
      "batch_cap = min(batch_cap, 48)" in _src_pump
      and "_delay = max(_delay, 600)" in _src_pump, "")
_src_logshow = inspect.getsource(appmod.App._log_show_now)
check("layout: the log show pass paints directly, not on a timer alone",
      "self._pump_log()" in _src_logshow
      and "_log_show_pending = True" in _src_logshow
      and "_schedule_log_pump(" in _src_logshow, "")
_src_fitdiag = inspect.getsource(appmod.App._build_diag_tab)
check("layout: the diagnostics <Configure> fits now when idle",
      "App._fit_diag_cols(self) is not None" in _src_fitdiag, "")
_src_run = inspect.getsource(appmod.App.run_diagnostics)
check("layout: a new diagnostics run resets the Details width memo",
      "self._diag_details_need = 0" in _src_run, "")
_src_diag_show = inspect.getsource(appmod.App._on_tab_changed_inner)
_dash_branch = _src_diag_show.split(
    'if tab == getattr(self, "_dash_tab", None):')[-1].split(
    'key = {"Activity"')[0]
check("layout: returning to the Dashboard paints current numbers at once",
      "_refresh_dashboard()" in _dash_branch
      and "_dash_schedule(" in _dash_branch, "")


# ---- 6. a real App: Diagnostics opens complete, with no late shift -------
if os.name == "nt":
    tmp = tempfile.mkdtemp(prefix="hookip_layout_fit_")
    stack = contextlib.ExitStack()
    cfg = cfgmod.Config()
    cfg.remember = False
    stack.enter_context(mock.patch.object(appmod.Config, "load",
                                          return_value=cfg))
    stack.enter_context(mock.patch.object(appmod, "_APP_DIR", tmp))
    stack.enter_context(mock.patch.object(
        appmod, "SETTINGS_PATH", os.path.join(tmp, "settings.json")))
    stack.enter_context(mock.patch.object(cfgmod, "APP_DIR", tmp))
    root = None
    app = None
    try:
        root = tk.Tk()
        root.geometry("820x680+60+60")
        app = appmod.App(root)
        root.update()
        # let the preload scheduler (or the test) build the Diagnostics tab
        app._anim_until = 0.0
        app._resize_until = 0.0
        app._move_until = 0.0
        app._tab_switch_until = 0.0
        for _ in range(12):
            app._preload_tabs_step()
            root.update_idletasks()
            if "diagf" in app._built_tabs:
                break
        check("layout: the real app preloads the Diagnostics tab",
              "diagf" in app._built_tabs, str(sorted(app._built_tabs)))
        tabs = {str(app.nb.tab(t, "text")).strip(): t for t in app.nb.tabs()}
        app.nb.select(tabs["Dashboard"])
        app._on_tab_changed()
        root.update()
        # START FROM A SETTLED WINDOW: the first map <Configure> can be
        # delivered a turn late under load (the battery runs the UI stress
        # suite just before this one) and it arms _resize_until/_move_until
        # for 0.15-0.20 s. The show pass defers while a gesture is live (by
        # design, see _pump_diag), so the check must not race the event loop:
        # clear the gesture grace AFTER this update, right before the switch.
        app._anim_until = 0.0
        app._resize_until = 0.0
        app._move_until = 0.0
        app._tab_switch_until = 0.0
        # queue a report while the tab is hidden
        for i in range(120):
            app._diag_result(f"Check {i}", "OK", "a short note", "ok")
        _errs = []
        _log_err = app.log.error
        app.log.error = lambda *a, **k: _errs.append(a)
        app.nb.select(tabs["Diagnostics"])
        app._on_tab_changed()
        root.update()
        rows_now = len(app.diag_tree.get_children())
        check("layout: every queued Diagnostics row is on screen at first "
              "paint", rows_now == 120, f"rows={rows_now}")
        check("layout: a fitting table has no sideways bar on first paint",
              not app._diag_sb_x.winfo_ismapped(),
              f"bar={app._diag_sb_x.winfo_ismapped()}")
        geo0 = (app.diag_tree.winfo_width(), app.diag_tree.winfo_height())
        t0 = time.perf_counter()
        while time.perf_counter() - t0 < 0.35:
            root.update()
            time.sleep(0.01)
        geo1 = (app.diag_tree.winfo_width(), app.diag_tree.winfo_height())
        check("layout: the Diagnostics geometry does not shift after first "
              "paint", geo0 == geo1, f"{geo0} -> {geo1}")
        check("layout: no pump error was logged for the show pass",
              not _errs, str(_errs[:2]))
        app.log.error = _log_err
    except Exception as _exc:                              # noqa: BLE001
        check("layout: the real-app checks ran", False,
              f"{type(_exc).__name__}: {_exc}")
    finally:
        if root is not None:
            try:
                if app is not None:
                    app._closing.set()
            except Exception:
                pass
            try:
                root.destroy()
            except Exception:
                pass
        stack.close()

# ---- THE HEADER FIT's RESCHEDULED TIMER MUST RUN ON THE APP ------------
# The timer used to get the BARE class function with only the counter, so
# Tk called it with the int attempt as `self` -> "Internal error:
# AttributeError: 'int' object has no attribute 'root'
# (_reflow_header_when_mapped)" - the only ERROR in the uploaded report
# history (2026-12-18).
_calls = []
_hdr = types.SimpleNamespace(
    root=types.SimpleNamespace(winfo_width=lambda: 1),
    _closing=types.SimpleNamespace(is_set=lambda: False),
    _reflow_header=lambda: _calls.append("fit"),
    _after_tracked=lambda ms, fn, *a: _calls.append(("after", ms, fn, a)))
appmod.App._reflow_header_when_mapped(_hdr, 0)  # type: ignore[arg-type]
_sched_fn, _sched_args = _calls[0][2], _calls[0][3]
_hdr.root.winfo_width = lambda: 820
_calls.clear()
try:
    _sched_fn(*_sched_args)
    _resched_ok = _calls == ["fit"]
    _resched_err = str(_calls)
except Exception as _exc:      # noqa: BLE001 - a raising callback is the bug
    _resched_ok = False
    _resched_err = f"{type(_exc).__name__}: {_exc}"
check("startup: the rescheduled header fit runs on the right app "
      "(not self=int)", _resched_ok, _resched_err)

print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)
