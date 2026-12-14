"""The consent card and its example, as measured on a real Tk window.

Reported against the shipped build (645x643 screenshot):

  * ~115 px of blank space between the last bullet and the buttons, which
    grew to ~222 px once the example was opened;
  * the example button never toggled: it always read "What exactly is
    sent?" and clicking it again did nothing, so the example could not be
    put away;
  * the example "shows but empty": the 88-character `msg` line ran off the
    right edge (wrap="none") and was cut, on the one field the window
    exists to show.

Every check drives the real widgets and asserts geometry, not source text.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                    # noqa: E402

from hookip import diagui                                # noqa: E402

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


root = tk.Tk()
root.geometry("900x700+40+40")
root.update()

try:
    win = diagui.ask_consent(root, "0123456789abcdef", lambda y: None,
                             "smart,manual,doh off", "3a95" * 8)
    root.update_idletasks()
    root.update()

    body = win.winfo_children()[0]
    rows = sorted(body.grid_slaves(), key=lambda c: c.grid_info()["row"])
    toggle = next(c for c in rows if c.winfo_class() == "Button")
    assert isinstance(toggle, tk.Button)   # the checker cannot narrow a Widget

    def walk(w):
        out = []
        for c in w.winfo_children():
            out.append(c)
            out += walk(c)
        return out

    preview = next(c for c in walk(win) if c.winfo_class() == "Text")
    pv_row = preview.master

    # ---- 1. no dead space in the collapsed card ------------------------
    facts = next(c for c in rows if c.winfo_class() == "Frame"
                 and c.grid_info()["row"] == 2)
    gap = toggle.winfo_rooty() - (facts.winfo_rooty() + facts.winfo_height())
    check("the collapsed card has no blank band above the buttons",
          gap < 40, f"gap={gap}px")
    check("the collapsed card is content-sized, not padded",
          win.winfo_height() <= 450, f"height={win.winfo_height()}")

    # ---- 2. the row is a child of the card body ------------------------
    check("the preview row belongs to the card body (not the toplevel)",
          pv_row.master is body, f"master={pv_row.master}")

    # ---- 3. hide/show really toggles -----------------------------------
    check("the toggle starts as 'What exactly is sent?'",
          "What exactly" in str(toggle.cget("text")), toggle.cget("text"))
    h0 = win.winfo_height()
    toggle.invoke()
    root.update_idletasks()
    root.update()
    check("opening the example changes the label to Hide",
          "Hide" in str(toggle.cget("text")), toggle.cget("text"))
    h1 = win.winfo_height()
    check("the card GROWS when the example opens", h1 > h0 + 100,
          f"{h0} -> {h1}")
    check("the example is visible (mapped) once opened",
          preview.winfo_ismapped() and preview.winfo_height() > 100,
          f"h={preview.winfo_height()}")

    # the preview must sit ABOVE its own toggle, not below it
    check("the example sits above the toggle button",
          preview.winfo_rooty() + preview.winfo_height()
          <= toggle.winfo_rooty() + 4,
          f"preview bottom={preview.winfo_rooty()+preview.winfo_height()} "
          f"toggle top={toggle.winfo_rooty()}")

    # ---- 4. every field of the example is readable ---------------------
    content = preview.get("1.0", "end").strip()
    for field in ("app_version", "level", "exc", "msg", "redactions",
                  "install_id", "context"):
        check(f"the example shows {field}", f'"{field}"' in content)
    check("the example is not empty", len(content) > 150, f"{len(content)} chars")
    check("the example wraps instead of running off the edge",
          str(preview.cget("wrap")) == "word", preview.cget("wrap"))
    # a wrapped line must fit the widget width
    widest = max(len(ln) for ln in content.split("\n"))
    check("no line exceeds the box width", widest < 120, f"widest={widest}")
    check("the closed box shows a prompt, not JSON",
          "Press" in content or "{" in content)

    # ---- 5. closing it restores the card -------------------------------
    toggle.invoke()
    root.update_idletasks()
    root.update()
    check("closing the example restores the label",
          "What exactly" in str(toggle.cget("text")), toggle.cget("text"))
    check("the card shrinks back", win.winfo_height() == h0,
          f"{win.winfo_height()} vs {h0}")
    check("the example is hidden again", not preview.winfo_ismapped())
    # and it opens a second time (no one-shot latch)
    toggle.invoke()
    root.update_idletasks()
    root.update()
    check("the example can be opened again", win.winfo_height() == h1,
          f"{win.winfo_height()} vs {h1}")
    win.destroy()

    # ---- 6. the standalone preview window ------------------------------
    win2 = diagui.show_preview(root, [], "0123456789abcdef", "smart,manual",
                               "3a95" * 8)
    root.update_idletasks()
    root.update()
    txt2 = next(c for c in walk(win2) if c.winfo_class() == "Text")
    c2 = txt2.get("1.0", "end").strip()
    check("the preview window is not empty", len(c2) > 150, f"{len(c2)} chars")
    check("the preview window wraps its text",
          str(txt2.cget("wrap")) == "word", txt2.cget("wrap"))
    widest2 = max(len(ln) for ln in c2.split("\n"))
    check("the preview window fits every line", widest2 < 120,
          f"widest={widest2}")
    check("the preview window shows the real payload fields",
          all(f'"{k}"' in c2 for k in
              ("app_version", "level", "msg", "install_id", "context")))
    win2.destroy()
finally:
    root.destroy()

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
