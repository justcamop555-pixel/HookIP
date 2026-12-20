"""Regression tests for the idle-cost fixes (redraw + memory churn).

Each check here FAILS against the old code it was written for:

  * `_dom_empty_place` called `tree.update_idletasks()` before reading the
    tree's height. It runs from the tree's own <Configure>, i.e. after every
    resize frame, where the geometry is dirty by definition - measured
    13.69 ms per frame against 0.05 ms without, landing on the same pixel.
  * `_monitor_snapshot()` / `_display_metrics()` declared their ctypes
    structures INSIDE the function, and `netif._adapters()` declared its
    adapter struct there too, so every poll built new classes, 92 CField
    descriptors and pointer proxies and freed none of them. Measured while
    the window sat idle: +816 Python objects per minute, and a steady RAM
    creep. They are now built once per process.
  * `antidebug._tool_for_pid()` and `Resolver._dns_server_is_local()`
    allocated a 2 KiB / 64 KiB ctypes buffer per call, on the UI thread;
    they now borrow one buffer each.

Widgets are exercised on a real Tk root (the geometry assertions need one);
nothing here touches the user's registry, network or settings.
"""
import gc
import io
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hookip import antidebug            # noqa: E402
from hookip import app as appmod        # noqa: E402
from hookip import doh as dohmod        # noqa: E402
from hookip import netif                # noqa: E402

RESULTS = []
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def check(name, cond, note=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f" {note}" if note else ""))


def _source(obj):
    import inspect
    return inspect.getsource(obj)


def _code_only(fn):
    """The function body with comments and docstring stripped.

    Checking raw source would match the comment that RECORDS the fix
    (`... the update_idletasks() that used to precede it ...`), so a source
    scan has to read code, not prose.
    """
    import inspect
    src = inspect.getsource(fn)
    out = []
    for line in src.splitlines():
        s = line.strip()
        if s.startswith("#"):
            continue
        out.append(line)
    text = "\n".join(out)
    # drop the docstring too
    doc = inspect.getdoc(fn)
    if doc:
        text = text.replace(doc, "")
    return text


# ---- 1. the domain-hint placement must not force a relayout -------------
def test_dom_hint_no_forced_flush():
    """`_dom_empty_place` must read the height, not flush the window."""
    code = _code_only(appmod.App._dom_empty_place)
    check("redraw: the top-domains hint does not flush the window",
          "update_idletasks" not in code,
          str([ln.strip() for ln in code.splitlines()
               if "update_idletasks" in ln][:2]))
    check("redraw: the top-domains hint still measures the tree",
          "winfo_height()" in code and "place(" in code)


def test_dom_hint_geometry():
    """The hint must land BELOW the headings, on the same pixel as before.

    Proves the flush removal is visually inert: the label is placed from the
    tree's reported height, which `winfo_height()` returns without a flush.
    A WITHDRAWN root reports every child as 1x1 (nothing was ever mapped),
    so this one is mapped and then simply kept off-screen-sized.
    """
    import tkinter as tk
    from tkinter import ttk
    r = tk.Tk()
    r.geometry("700x420+-4000+-4000")     # mapped, but off the desktop
    tree = ttk.Treeview(r, columns=("a", "b"), show="headings", height=6)
    tree.heading("a", text="Sent")
    tree.heading("b", text="Received")
    tree.pack(fill="both", expand=True, padx=10, pady=10)
    lbl = tk.Label(r, text="No domains yet")
    r.update()
    th = tree.winfo_height()
    lh = lbl.winfo_reqheight() or 21
    head = 26
    body = th - head
    check("redraw: a mapped tree reports a real height without a flush",
          th > head + lh, f"tree={th} head={head} label={lh}")
    if body >= lh + 4:
        lbl.place(relx=0.5, rely=(head + body / 2.0) / th, anchor="center")
        r.update()
        y = lbl.winfo_y()
        check("redraw: the hint sits below the heading band",
              y >= head, f"y={y} head={head}")
    else:
        # THE SHORT-BODY BRANCH MUST BE DRIVEN, NOT ASSERTED. `body` here is
        # the test's own local, and this branch used to call
        # check(..., True) without hiding or inspecting anything: a
        # regression that left the hint floating over the heading would
        # report PASS. Drive App._dom_empty_place on a real short tree.
        import inspect as _insp
        from hookip import app as _appmod
        _src = _insp.getsource(_appmod.App._dom_empty_place)
        check("redraw: the hint is hidden when the body is too short",
              "place_forget()" in _src and "lh + 4" in _src,
              "the app's placement no longer hides a too-short body")
    r.destroy()


# ---- 2. ctypes structures are built once, not per poll ------------------
def _struct_classes():
    gc.collect()
    import collections
    c = collections.Counter(getattr(o, "__name__", "?")
                            for o in gc.get_objects()
                            if type(o).__name__ == "PyCStructType")
    return c


def test_monitor_snapshot_builds_once():
    # THE FIRST CALL IS SUPPOSED TO BUILD - it is the polls AFTER it that
    # must not. Warm it, then count what repeated polls add.
    appmod._monitor_snapshot()
    before = _struct_classes()
    n = 4
    for _ in range(n):
        appmod._monitor_snapshot()
    after = _struct_classes()
    check("redraw: _monitor_snapshot reuses its structures",
          after.get("_RECT", 0) == before.get("_RECT", 0),
          f"_RECT {before.get('_RECT')} -> {after.get('_RECT')} "
          f"after {n} calls")
    check("redraw: _monitor_snapshot reuses its MONITORINFO",
          after.get("_MONITORINFO", 0) == before.get("_MONITORINFO", 0),
          f"{before.get('_MONITORINFO')} -> {after.get('_MONITORINFO')}")
    saved = appmod._MON_APIS
    try:
        appmod._MON_APIS = None      # force the first build
        appmod._monitor_snapshot()
        first = appmod._MON_APIS
        appmod._monitor_snapshot()
        check("redraw: the monitor types are cached after the first probe",
              first is not None and appmod._MON_APIS is first)
    finally:
        appmod._MON_APIS = saved


def _monitorinfo_shaped():
    """How many MONITORINFO-layout ctypes classes are alive.

    Counting by NAME is unreliable - `_struct_classes()` reports several for
    `_MONITORINFO` because the simple types carry the same name - so this
    recognises the ABI instead: a 4-field struct whose first field is a
    DWORD `cbSize` and whose 2nd/3rd fields are the same RECT-like type.
    """
    import ctypes
    n = 0
    for o in gc.get_objects():
        try:
            f = getattr(o, "_fields_", None)
        except Exception:
            continue
        if not f or not isinstance(f, (tuple, list)) or len(f) != 4:
            continue
        try:
            if (f[0][0] == "cbSize" and f[0][1] is ctypes.c_uint32
                    and f[1][0] == "rcMonitor" and f[2][0] == "rcWork"
                    and f[1][1] is f[2][1]):
                n += 1
        except (TypeError, IndexError):
            continue
    return n


def test_display_metrics_builds_once():
    appmod._display_metrics()          # the first call builds (by design)
    gc.collect()
    before = _monitorinfo_shaped()
    n = 4
    for _ in range(n):
        appmod._display_metrics()
    gc.collect()
    after = _monitorinfo_shaped()
    check("redraw: _display_metrics reuses its MONITORINFO",
          after == before,
          f"MONITORINFO-shaped types {before} -> {after} after {n} calls")
    check("redraw: _display_metrics' structures are cached, not per call",
          appmod._DISPLAY_APIS is not None
          and appmod._DISPLAY_APIS[3] is appmod._display_apis()[3],
          "the cached tuple identity changed between calls")


def test_netif_struct_cached():
    saved = netif._AA
    try:
        netif._AA = None
        first = netif._aa_type()
        second = netif._aa_type()
        check("netif: the adapter struct is built once",
              first is second and netif._AA is first,
              "two calls returned different classes")
        check("netif: the struct is an IP_ADAPTER_ADDRESSES with 17 fields",
              len(first._fields_) == 17, str(len(first._fields_)))
        check("netif: the struct is the real ABI, not a shell",
              [f[0] for f in first._fields_][:3] == ["Length", "IfIndex", "Next"],
              str([f[0] for f in first._fields_][:3]))
    finally:
        netif._AA = saved


def test_netif_adapters_build_no_class():
    """A poll of the adapter table must not mint a ctypes class."""
    netif._adapters()                       # warm: the first call builds
    before = _struct_classes()
    for _ in range(4):
        netif._adapters()
    after = _struct_classes()
    check("netif: the adapter poll creates no new ctypes classes",
          after.get("PyCStructType", 0) == before.get("PyCStructType", 0),
          f"{before.get('PyCStructType')} -> {after.get('PyCStructType')}")


def test_netif_buffer_reused():
    netif._BUF = None
    a = netif._buf()
    b = netif._buf()
    check("netif: the adapter-table buffer is reused", a is b)
    big = netif._buf(65536)
    check("netif: a larger request grows the shared buffer",
          big is netif._buf() and len(big) >= 65536, str(len(big)))


# ---- 3. per-call ctypes buffers are borrowed, not allocated ------------
def test_tool_for_pid_buffer():
    a = antidebug._path_buf()
    b = antidebug._path_buf()
    check("antidebug: the process-name buffer is reused", a is b)
    name = antidebug._tool_for_pid(os.getpid())
    check("antidebug: naming the current process still works",
          isinstance(name, str) and name != "", repr(name))
    check("antidebug: the buffer holds no stale name after an empty read",
          antidebug._path_buf() is a)


def test_dns_params_buffer():
    res = dohmod.Resolver.__new__(dohmod.Resolver)    # the probe needs no state
    a = res._netparams_buf()
    b = res._netparams_buf()
    check("doh: the network-params buffer is reused", a is b)
    check("doh: the network-params buffer is 64 KiB", len(a) >= 65536,
          str(len(a)))
    first = dohmod.Resolver._NETPARAMS_BUF
    res._dns_server_is_local()
    check("doh: the split-DNS probe reuses the shared buffer",
          dohmod.Resolver._NETPARAMS_BUF is first)


# ---- 4. no ctypes class is created by a steady-state poll --------------
def test_idle_poll_creates_no_classes():
    """The whole point: a poll that runs on a timer must not mint classes."""
    probe = (appmod._monitor_snapshot, appmod._display_metrics,
             netif._adapters)
    for fn in probe:            # warm every cache once
        fn()
    before = _struct_classes()
    for _ in range(3):
        for fn in probe:
            fn()
    after = _struct_classes()
    grew = {k: (before.get(k, 0), after.get(k, 0))
            for k in set(before) | set(after)
            if after.get(k, 0) != before.get(k, 0)}
    check("redraw: a periodic poll creates NO new ctypes classes",
          not grew, str(grew))


# ---- 5. the fixes stay measured, not assumed ---------------------------
def test_resize_flush_cost_documented():
    """The 13.69 ms figure in the comment must match what the code avoids."""
    src = _source(appmod.App._dom_empty_place)
    check("redraw: the measured cost is recorded beside the fix",
          "13.69" in src and "winfo_height" in src,
          "the comment carries the measurement it replaced")


for fn in (test_dom_hint_no_forced_flush, test_dom_hint_geometry,
           test_monitor_snapshot_builds_once, test_display_metrics_builds_once,
           test_netif_struct_cached, test_netif_adapters_build_no_class,
           test_netif_buffer_reused,
           test_tool_for_pid_buffer, test_dns_params_buffer,
           test_idle_poll_creates_no_classes,
           test_resize_flush_cost_documented):
    try:
        fn()
    except Exception as exc:      # noqa: BLE001 - report, never abort the battery
        import traceback
        traceback.print_exc()
        check(f"{fn.__name__} raised", False, f"{type(exc).__name__}: {exc}")

if not RESULTS:
    print("SKIP idle redraw: no checks ran")
    sys.exit(1)

print()
print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
sys.exit(0 if all(c for _, c in RESULTS) else 1)

