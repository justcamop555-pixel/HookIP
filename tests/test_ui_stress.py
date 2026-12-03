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
        tabs = app.nb.tabs()
        check("stress setup: four tabs", len(tabs) == 4, str(tabs))
        holders = [app.nb.nametowidget(t) for t in tabs]
        empty = []
        first_visit = True
        for i in range(30):
            idx = (i * 3 + i // 7) % 4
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
              {"logf", "setf", "diagf"} <= app._built_tabs,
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


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 — report, never hang the battery
        check("UI stress suite completed without an exception",
              False, f"{type(exc).__name__}: {exc}")
    print()
    print(f"Summary: {sum(1 for _, c in RESULTS if c)}/{len(RESULTS)} passed")
    sys.exit(0 if all(c for _, c in RESULTS) else 1)