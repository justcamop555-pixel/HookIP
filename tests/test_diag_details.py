"""The Diagnostics Details column must never hide its text.

Reported: "fix gui layout. i cant see beyond" - the screenshot shows every
Details note running off the right edge with no way to reach it.

Measured before the fix at the 812 px default: the Details column was
323 px, the notes measured 438-3690 px, and the horizontal bar NEVER
appeared, because "fits" was decided from the three COLUMN widths only.

Asserted here on the real app:
  * the Details column grows to the measured width of its content;
  * the sideways bar is shown exactly when the content is wider;
  * the bar's command really moves the table, and fully right reveals
    the end of the longest line;
  * a column that fits hides the bar again.
"""
import sys

import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import time                                                # noqa: E402
import tkinter as tk                                       # noqa: E402

from _sandbox import isolate_app_dir as _isolate_app_dir    # noqa: E402

_isolate_app_dir("diag_details")   # App() must never read the REAL settings
from hookip import app as appmod                           # noqa: E402

FAILED = []
TOTAL = 0


def check(name, cond, detail=""):
    global TOTAL
    TOTAL += 1
    if cond:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}  {detail}")
        FAILED.append(name)


def settle(root, ms=400):
    end = time.monotonic() + ms / 1000.0
    while time.monotonic() < end:
        root.update()
        time.sleep(0.01)


root = tk.Tk()
win = appmod.App(root)
root.deiconify()
settle(root, 2200)
for tab in win.nb.tabs():
    if str(win.nb.tab(tab, "text")).strip().startswith("Diagnostics"):
        win.nb.select(tab)
settle(root, 1200)

tree = win.diag_tree
sb = win._diag_sb_x
font = "TkDefaultFont"


def measure(text):
    return int(float(tree.tk.call("font", "measure", font, text)))


try:
    tree.delete(*tree.get_children())
    wide = ("13 installed Store app(s) are NOT exempted from Windows "
            "loopback isolation and will bypass HookIP while it runs")
    win._diag_result("UWP loopback", "warn", wide, "warn")
    settle(root, 700)

    need = measure(wide)
    width = int(tree.column("details", "width"))
    check("diagnostics: Details grows to the measured width of its text",
          width >= need, f"column {width} px, text needs {need} px")

    check("diagnostics: a sideways bar appears when the text is too wide",
          bool(sb.winfo_ismapped()), "bar hidden with clipped text")

    # NOT STRETCHED: a stretching column absorbs the slack and leaves the
    # table with no xview range, so the bar would have nothing to move.
    check("diagnostics: Details does not stretch the slack away",
          str(tree.column("details", "stretch")) in ("0", "false", "False"),
          f"stretch={tree.column('details', 'stretch')}")

    before = [round(v, 3) for v in tree.xview()]
    root.tk.call(sb.cget("command"), "moveto", "1.0")
    settle(root, 250)
    after = [round(v, 3) for v in tree.xview()]
    check("diagnostics: the bar's command moves the table",
          after != before, f"{before} -> {after}")
    check("diagnostics: scrolled fully right, the END is reachable",
          tree.xview()[1] >= 0.999, str(after))

    # the thumb must follow the table, or the bar lies about the position
    check("diagnostics: the bar's thumb tracks the table",
          [round(v, 2) for v in sb.get()] == [round(v, 2) for v in
                                              tree.xview()],
          f"bar {[round(v, 2) for v in sb.get()]} "
          f"tree {[round(v, 2) for v in tree.xview()]}")

    # THE ARROW PRESS MUST MOVE THE TABLE BY A REAL STEP. The bar keeps
    # _hscrollbar's own command (60 units on a Treeview); replacing it with
    # a raw `tree.xview(*a)` made the arrows move ONE UNIT of Tk's column
    # table - measured 0.0006 of the view per press against 0.0333 through
    # the bar's command, i.e. a dead arrow (the same bug the log tab had).
    tree.xview_moveto(0.0)
    settle(root, 250)
    arrow_before = tree.xview()[0]
    root.tk.call(sb.cget("command"), "scroll", "1", "units")
    settle(root, 250)
    arrow_delta = tree.xview()[0] - arrow_before
    check("diagnostics: the bar's ARROW moves the table a real step",
          arrow_delta > 0.01, f"delta={arrow_delta:.4f} (want > 0.01)")
    check("diagnostics: the bar's thumb tracks the arrow step",
          [round(v, 2) for v in sb.get()] == [round(v, 2) for v in
                                              tree.xview()],
          f"bar {[round(v, 2) for v in sb.get()]} "
          f"tree {[round(v, 2) for v in tree.xview()]}")

    # A SHORT TABLE MUST NOT LEAVE A USELESS BAR: the bar is shown only
    # when the columns really exceed the pane, so it must go away again.
    tree.delete(*tree.get_children())
    win._diag_result("DoH bypassed domains", "skipped", "ok", "info")
    settle(root, 700)
    total_w = sum(int(tree.column(c, "width"))
                  for c in ("check", "result", "details"))
    fits = total_w <= tree.winfo_width()
    check("diagnostics: a fitting table hides the sideways bar",
          bool(sb.winfo_ismapped()) != fits,
          f"columns {total_w} px vs pane {tree.winfo_width()} px, "
          f"bar shown={bool(sb.winfo_ismapped())}")
finally:
    try:
        win._stop_pill_pulse()
    except Exception:      # noqa: BLE001
        pass
    try:
        root.destroy()
    except tk.TclError:
        pass

print(f"Summary: {TOTAL - len(FAILED)}/{TOTAL} passed")
sys.exit(1 if FAILED else 0)
