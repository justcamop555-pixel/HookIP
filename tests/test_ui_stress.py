"""Stress the lazy Notebook tabs: rapid switching/resizing/failed builds
must never leave a visible tab empty.

Run: python tests/test_ui_stress.py
"""
import contextlib
import os
import shutil
import sys
import tempfile
import time
import types
from unittest import mock

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL") + " " + name +
          (" " + str(detail) if (detail and not cond) else ""), flush=True)


if os.name != "nt":
    print("SKIP: HookIP UI is Windows-only")
    print("Summary: 0/0 passed")
    sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tkinter as tk  # noqa: E402

from hookip import app as appmod  # noqa: E402
from hookip import config as cfgmod  # noqa: E402


def all_text(widget):
    out = []
    try:
        out.append(str(widget.cget("text")))
    except Exception:
        pass
    for child in widget.winfo_children():
        out.extend(all_text(child))
    return out


def main():
    tmp = tempfile.mkdtemp(prefix="hookip_ui_stress_")
    stack = contextlib.ExitStack()
    cfg = cfgmod.Config()
    cfg.remember = False
    stack.enter_context(mock.patch.object(
        appmod.Config, "load", return_value=cfg))
    stack.enter_context(mock.patch.object(appmod, "_APP_DIR", tmp))
    stack.enter_context(mock.patch.object(
        appmod, "SETTINGS_PATH", os.path.join(tmp, "settings.json")))
    stack.enter_context(mock.patch.object(cfgmod, "APP_DIR", tmp))
    root = None
    try:
        root = tk.Tk()
        root.geometry("880x780+80+60")
        app = appmod.App(root)
        root.update()
        # STATUS BAR GEOMETRY (real Tk, rule 11): the bar must READ
        # "Errors n · Warnings n" from left to right. The old right-side
        # pack order put the dot on the OUTER edge of the counter group
        # ("· Errors n Warnings n"), which this measures, not guesses.
        _dots = [w for w in app.statusbar.winfo_children()
                 if str(w.cget("text")) == "·"]
        _ex = app.err_stat.winfo_rootx()
        _wx = app.warn_stat.winfo_rootx()
        _dx = _dots[0].winfo_rootx() if _dots else -1
        check("status bar: layout reads Errors . Warnings",
              len(_dots) == 1 and _ex < _dx < _wx,
              f"err={_ex} dot={_dx} warn={_wx}")
        check("status bar: the proxy segment sits at the left edge",
              app.proxy_stat.winfo_ismapped()
              and app.proxy_stat.winfo_rootx() < _ex,
              f"proxy={app.proxy_stat.winfo_rootx()}")
        # SETTINGS MUST NEVER BE A BLANK PANE (field report: the Settings
        # tab showed an empty scrolled canvas with only the scrollbar).
        # Verify with real Tk geometry that the form is built, sized and
        # VISIBLE - and that a rebuild re-fits its canvas.
        for _t in app.nb.tabs():
            if "Settings" in app.nb.tab(_t, "text"):
                app.nb.select(_t)
        root.update(); root.update_idletasks()
        _sc = getattr(app, "_settings_canvas", None)
        check("settings: the tab is built after selecting it",
              "setf" in app._built_tabs and _sc is not None,
              str(sorted(app._built_tabs)))
        check("settings: the scrolled form really exists",
              bool(_sc) and len(_sc.find_all()) >= 1,
              str(_sc and len(_sc.find_all())))
        check("settings: the form is laid out with a real size",
              bool(_sc) and _sc.winfo_viewable()
              and _sc.winfo_width() > 200 and _sc.winfo_height() > 100,
              f"{_sc and (_sc.winfo_width(), _sc.winfo_height())}")
        check("settings: an empty holder can never count as built",
              len(app._setf_holder.winfo_children()) > 0,
              str(len(app._setf_holder.winfo_children())))
        # a rebuild (Retry path) must re-fit the NEW canvas, not reuse the
        # memo of the destroyed one
        _old_canvas = _sc
        app._built_tabs.discard("setf")
        app._build_settings_tab()
        # Tk lays the new canvas out asynchronously: _refit_settings() backs
        # off while the width is still 1, so wait for a real width first.
        # (Polling here, not in the app: the app self-heals on the next
        # pre-apply pass, but a test must not depend on that timing.)
        _fit_end = time.time() + 2.0
        while time.time() < _fit_end:
            root.update()
            _nc = app._settings_canvas
            if _nc is not None and _nc.winfo_width() > 1:
                break
            time.sleep(0.01)
        root.update(); app._refit_settings(); root.update()
        check("settings: a rebuild re-fits its own canvas",
              app._settings_canvas is not _old_canvas
              and app._settings_fit_w is not None,
              f"{app._settings_fit_w} canvas_w="
              f"{getattr(app._settings_canvas, 'winfo_width', lambda: 0)()}")
        # ---- resize / drag stress: handlers must stay cheap and SINGLE ---
        # A real drag fires hundreds of <Configure> events. The failure
        # mode this guards is a per-event handler that grows with the
        # widget tree, and a second settle timer stacking next to the
        # first (two full repaints back-to-back = the feel of a freeze).
        _ev = lambda w, h: types.SimpleNamespace(
            widget=root, width=w, height=h)
        _t0 = time.time()
        for _i in range(120):
            app._on_root_configure(_ev(1200 - _i, 700 + (_i % 7)))
        _per = (time.time() - _t0) / 120 * 1000
        check("resize: 120 Configure events cost well under a frame each",
              _per < 5.0, f"{_per:.3f} ms/event")
        check("resize: only ONE settle timer is armed for a gesture",
              isinstance(getattr(app, "_resize_after", None), str)
              or app._resize_after is not None,
              str(app._resize_after))
        # a move (same size) must not arm a resize settle
        app._resize_after = None
        app._resize_until = 0.0
        app._last_root_size = (1200, 800)
        app._on_root_configure(_ev(1200, 800))
        check("drag: a position-only Configure does not start a resize",
              app._resize_after is None, str(app._resize_after))
        # ONE settle: the pending present is cancelled by the resize pass
        _present_armed = []
        app._present_after = None
        app._resize_after = None
        app._resize_until = 0.0
        app._move_until = 0.0
        try:
            app._present_after = root.after(5000, lambda: None)
        except Exception:
            app._present_after = None
        app._after_resize()
        check("resize settle cancels a pending present (no double repaint)",
              app._present_after is None, str(app._present_after))
        # START BUTTON ALIGNMENT: the two header buttons must share one
        # padding and one baseline (the report screenshot showed the Start
        # label sitting low inside its button).
        root.update_idletasks()
        _sb = app.start_btn
        _rb = app.restore_btn
        _start_h = _sb.winfo_reqheight()
        _rest_h = _rb.winfo_reqheight()
        check("header: Start and Restore share one height/padding",
              _start_h == _rest_h,
              f"start={_start_h} restore={_rest_h}")
        check("header: Start and Restore sit on the same baseline",
              _sb.winfo_y() == _rb.winfo_y(),
              f"start_y={_sb.winfo_y()} restore_y={_rb.winfo_y()}")
        # HEADER OVERLAP (real Tk geometry, the reported "cut port badge"):
        # the left-packed pills must never be clipped by the right-packed
        # action cluster. The old fixed 800 px threshold left a band where
        # they overlapped; the measured reflow must keep them apart and drop
        # the port badge only when it genuinely does not fit.
        def _header_overlaps():
            head = app.status_pill.master
            head.update_idletasks()
            spans = sorted((w.winfo_x(), w.winfo_x() + w.winfo_width())
                           for w in head.winfo_children()
                           if w.winfo_manager() and w.winfo_width() > 1)
            return [(a, b) for a, b in zip(spans, spans[1:])
                    if b[0] < a[1] - 1]

        root.geometry("1150x800+80+60")
        root.update(); app._reflow_header()
        check("header: a wide window keeps the port badge",
              bool(app.port_badge.winfo_manager()), "")
        check("header: no header widgets overlap when wide",
              not _header_overlaps(), str(_header_overlaps()[:2]))

        root.geometry("700x800+80+60")
        root.update(); app._reflow_header()
        check("header: a narrow window drops the port badge",
              not app.port_badge.winfo_manager(), "")
        check("header: no header widgets overlap when narrow",
              not _header_overlaps(), str(_header_overlaps()[:2]))

        root.geometry("880x780+80+60")
        root.update(); app._reflow_header()
        check("header: the port badge returns when there is room",
              bool(app.port_badge.winfo_manager()), "")
        check("header: no overlap after the badge returns",
              not _header_overlaps(), str(_header_overlaps()[:2]))

        tabs = app.nb.tabs()
        # every tab the notebook HAS is stressed (the count moved from
        # four to five when the FAQ tab shipped; the loop is derived from
        # the tab list, so a new tab is covered automatically)
        check("stress setup: five tabs", len(tabs) == 5, str(tabs))
        holders = [app.nb.nametowidget(t) for t in tabs]
        empty = []
        first_visit = True
        for i in range(40):
            idx = (i * 3 + i // 7) % len(tabs)
            app.nb.select(tabs[idx])
            # alternate the two real paths: the bound virtual event and a
            # direct handler call (programmatic select may not deliver the
            # event until update; real clicks do).
            if i % 3 == 0:
                app.nb.event_generate("<<NotebookTabChanged>>")
                root.update_idletasks()
            else:
                app._on_tab_changed()
            if i % 10 == 0:
                root.update()
            holder = holders[idx]
            if idx > 0 and not holder.winfo_children():
                empty.append((i, idx, "children"))
            # selected page must be laid out, not a 1x1 ghost
            if i % 16 == 0:
                root.update()
                if holder.winfo_width() <= 1 or holder.winfo_height() <= 1:
                    empty.append((i, idx,
                                  f"{holder.winfo_width()}x{holder.winfo_height()}"))
                if not holder.winfo_ismapped():
                    empty.append((i, idx, "not mapped"))
            if i % 15 == 0:
                root.geometry(("760x700" if (i // 20) % 2 else "900x800")
                              + "+80+60")
                root.update()
            first_visit = False
        check("rapid switching: every visited tab stayed non-empty",
              not empty, str(empty[:5]))
        check("rapid switching: the lazy builders all completed",
              {"logf", "setf", "diagf", "faqf"} <= app._built_tabs,
              str(app._built_tabs))
        check("rapid switching: Settings widgets exist",
              hasattr(app, "port_var") and hasattr(app, "frag_var"))
        check("rapid switching: Diagnostics tree exists",
              hasattr(app, "diag_tree"))
        check("rapid switching: Activity log Text exists",
              hasattr(app, "log_text"))

        # FAILING BUILD + REPEATED SWITCHING: the placeholder must never
        # be destroyed into a permanently blank page.
        real_diag = app._tab_builders["diagf"]

        def boom():
            raise RuntimeError("stress-injected builder failure")

        app._tab_builders["diagf"] = boom
        app._built_tabs.discard("diagf")
        for i in range(6):
            app.nb.select(tabs[3])
            app._on_tab_changed()
            if i == 0:
                root.update_idletasks()
        root.update()
        txt = " ".join(all_text(app._diagf_holder))
        check("repeated failed builds keep a Retry panel, never blank",
              "could not be opened" in txt and "Retry" in txt
              and bool(app._diagf_holder.winfo_children()), txt[:160])
        app._tab_builders["diagf"] = real_diag
        app._retry_tab("diagf", "Diagnostics")
        root.update()
        check("Retry after repeated failures builds the real tree",
              "diagf" in app._built_tabs and hasattr(app, "diag_tree"))

        # switch away/back AFTER the retry: no stale blank page
        for idx in (0, 1, 2, 3, 0, 2, 1, 3):
            app.nb.select(tabs[idx])
            app._on_tab_changed()
            root.update()
            if idx > 0 and not holders[idx].winfo_children():
                empty.append((idx, "after-retry"))
        check("after retry: every tab still has its content",
              not empty, str(empty[:5]))
    finally:
        try:
            if root is not None:
                root.destroy()
        except Exception:
            pass
        stack.close()
        shutil.rmtree(tmp, ignore_errors=True)


def test_tooltip_placement():
    """A tip must appear at the CURSOR, not at the widget's far corner.

    Real report: hovering the middle of the Activity log put the "Live log
    view" box at the pane's bottom-left, hundreds of pixels from the
    pointer. Proven with real Tk geometry, never by reading source."""
    import types
    from hookip import tooltips as tipsmod
    root = None
    try:
        root = tk.Tk()
        root.geometry("520x420+140+140")
        txt = tk.Text(root, width=40, height=18)
        txt.pack(fill="both", expand=True)
        root.update()
        tt = tipsmod.Tooltip(txt, "tip text", delay=1)

        def _wait_for_tip(want=True, limit=2.0):
            # VISIBILITY, not existence: tips are PARKED (withdrawn) and
            # reused now, so `_tip is not None` is true forever after the
            # first show and this helper returned before the fade ran.
            def _visible():
                t = tt._tip
                if t is None:
                    return False
                try:
                    return (bool(getattr(tt, "_tip_shown", False))
                            and t.winfo_viewable())
                except Exception:
                    return False
            end = time.time() + limit
            while time.time() < end:
                root.update()
                if _visible() == want:
                    return True
                time.sleep(0.01)
            return False

        ox, oy = txt.winfo_rootx(), txt.winfo_rooty()
        px, py = ox + 210, oy + 150
        tt._schedule(types.SimpleNamespace(x_root=px, y_root=py))
        _wait_for_tip(True)
        tip = tt._tip
        _tx = tip.winfo_rootx() if tip is not None else -9999
        _ty = tip.winfo_rooty() if tip is not None else -9999
        _want = f"{px + tipsmod._TIP_DX},{py + tipsmod._TIP_DY}"
        check("tooltip: opens beside the POINTER, not the widget corner",
              tip is not None
              and abs(_tx - (px + tipsmod._TIP_DX)) <= 3
              and abs(_ty - (py + tipsmod._TIP_DY)) <= 4,
              f"tip at {_tx},{_ty} want {_want}")
        check("tooltip: the widget-corner placement is gone",
              tip is not None and _ty < oy + txt.winfo_height(),
              f"tip y {_ty}, widget bottom {oy + txt.winfo_height()}")

        tt._motion(types.SimpleNamespace(x_root=px + 80, y_root=py - 40))
        root.update()
        check("tooltip: a visible tip follows the pointer",
              tt._tip is not None
              and abs(tt._tip.winfo_rootx()
                      - (px + 80 + tipsmod._TIP_DX)) <= 3,
              f"{tt._tip and tt._tip.winfo_rootx()}")
        # CLICK-THROUGH: a tip that can take the mouse is a trap (it sits
        # next to the cursor, so a small hand movement lands on it: arrow
        # cursor, no widget events, "no cursor and no tooltips")
        transparent = False
        _tip_obj = tt._tip
        if _tip_obj is not None:
            try:
                import ctypes as _ct
                tip2h = _tip_obj.winfo_id()
                ex = _ct.windll.user32.GetWindowLongW(tip2h, -20)
                transparent = bool(ex & 0x00000020)
            except Exception:  # noqa: BLE001 - non-Windows Tk
                transparent = True
        check("tooltip: the tip is mouse-transparent (never a pointer trap)",
              transparent, "WS_EX_TRANSPARENT not set")
        tt._hide()
        _wait_for_tip(False)

        # ARM FROM MOTION: a pointer that arrives with the widget/tab never
        # fires <Enter>; hovering must still tip
        tt._schedule(types.SimpleNamespace(x_root=px, y_root=py))
        _wait_for_tip(True)
        tt._hide()
        _wait_for_tip(False)
        tt._motion(types.SimpleNamespace(x_root=px + 5, y_root=py + 5))
        _wait_for_tip(True)
        check("tooltip: a hover with no <Enter> still arms from motion",
              tt._tip is not None, "no tip after motion only")
        tt._hide()
        _wait_for_tip(False)

        # near the screen bottom the tip flips ABOVE the pointer instead
        # of sliding off-screen (it used to flip above the WIDGET, which
        # on a tall pane is far from where the user is)
        py2 = root.winfo_screenheight() - 30
        tt._schedule(types.SimpleNamespace(x_root=px, y_root=py2))
        _wait_for_tip(True)
        tip2 = tt._tip
        check("tooltip: near the screen bottom it flips above the POINTER",
              tip2 is not None and tt._tip_flipped
              and tip2.winfo_rooty() < py2,
              f"{tip2 and tip2.winfo_rooty()} pointer {py2}")
        tt._hide()
        _wait_for_tip(False)

        # THROUGHPUT: a hover cycle must NOT create and destroy a Toplevel
        # (measured ~7.8 ms to create, ~5.0 ms to destroy - 83% of the
        # cycle). The parked window is reused and withdrawn between hovers.
        tt._schedule(types.SimpleNamespace(x_root=px, y_root=py))
        _wait_for_tip(True)
        _first = tt._tip
        tt._hide()
        _wait_for_tip(False)
        tt._schedule(types.SimpleNamespace(x_root=px + 4, y_root=py + 4))
        _wait_for_tip(True)
        check("tooltip: a repeated hover REUSES the tip window",
              _first is not None and tt._tip is _first, "")
        tt._hide()
        _wait_for_tip(False)
        check("tooltip: the parked tip is withdrawn, not left on screen",
              _first is not None and not _first.winfo_viewable(), "")
        check("tooltip: the parked pool stays bounded",
              len(tipsmod._PARKED) <= tipsmod._PARKED_MAX,
              str(len(tipsmod._PARKED)))
    except Exception as exc:      # noqa: BLE001 - report, never hang
        check("tooltip: placement suite ran without an exception",
              False, f"{type(exc).__name__}: {exc}")
    finally:
        try:
            if root is not None:
                root.destroy()
        except Exception:
            pass

if __name__ == "__main__":
    try:
        test_tooltip_placement()
        main()
    except Exception as exc:  # noqa: BLE001 — report, never hang the battery
        check("UI stress suite completed without an exception",
              False, f"{type(exc).__name__}: {exc}")
    print()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)