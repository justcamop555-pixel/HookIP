"""Does the consent card show the WHOLE record, unclipped?"""
import sys

import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk

from hookip import diagui

_pass = _fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
        print(f"PASS {name}" + (f"  {detail}" if detail else ""))
    else:
        _fail += 1
        print(f"FAIL {name}" + (f"  {detail}" if detail else ""))


root = tk.Tk()
root.geometry("900x700+40+40")
root.update()
win = diagui.ask_consent(root, "0123456789abcdef", lambda y: None,
                         "smart,manual,doh off", "a" * 32)
root.update_idletasks()
root.update()


def find_text(w):  # -> tk.Text | None
    for c in w.winfo_children():
        if c.winfo_class() == "Text":
            return c
        r = find_text(c)
        if r is not None:
            return r
    return None


def find_button(w, label):  # -> tk.Button | None
    for c in w.winfo_children():
        if c.winfo_class() == "Button" and c.cget("text") == label:
            return c
        r = find_button(c, label)
        if r is not None:
            return r
    return None


txt = find_text(win)
assert txt is None or isinstance(txt, tk.Text)
check("the preview box exists", txt is not None)

if txt is not None:
    # before pressing the link the box is a one-line hint, not a lie
    check("the closed box shows a hint, not stale JSON",
          "What exactly is sent" in txt.get("1.0", "end")
          or "would send" in txt.get("1.0", "end"),
          txt.get("1.0", "end").strip()[:50])
    check("the box is not editable", str(txt.cget("state")) == "disabled")

    btn = find_button(win, "What exactly is sent?")
    assert btn is None or isinstance(btn, tk.Button)
    check("the reveal link exists", btn is not None)
    if btn is not None:
        btn.invoke()
        root.update_idletasks()
        root.update()
        content = txt.get("1.0", "end").strip()
        lines = len(content.split("\n"))
        box = int(str(txt.cget("height")))
        shown_c = txt.count("1.0", "end", "displaylines")
        _v = shown_c[0] if isinstance(shown_c, tuple) else shown_c
        shown = int(_v) if _v is not None else 0
        check("revealing it fills the box with JSON", "{" in content, content[:30])
        check("every FIELD is present", all(
            f'"{k}"' in content for k in
            ("app_version", "level", "exc", "msg", "redactions",
             "install_id", "context")), "")
        # THE REAL BUG: the box was too short for the wrapped text, so
        # install_id fell below the visible area with no scrollbar.
        scroll = txt.cget("yscrollcommand")
        fits = shown <= box or bool(scroll)
        check("the box is tall enough for the wrapped text, or scrolls",
              fits, f"needs {shown} display lines, box is {box}")
        check("install_id is reachable without scrolling",
              shown <= box, f"{shown} vs {box}")
        y1 = txt.yview()[1]
        check("the last line is on screen", y1 >= 0.999, str(txt.yview()))

root.destroy()
print(f"\nSummary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
