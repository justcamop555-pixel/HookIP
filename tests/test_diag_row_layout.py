"""The Settings status row must never paint outside the window.

Reported: "when bug report could not sent but it beyond than whole gui".

Measured before the fix, at the DEFAULT 820 px window with a timed-out
uploader: the status Label asked for 956 px and was laid out at x=109, so
it ran 245 px past the right edge; the form's own bbox was 1728 px while
the canvas scrollregion said 961 px, so the right half of the form could
not even be scrolled to.

This suite builds the REAL app and asserts, for every failure message and
at every supported width:
  * the status label's right edge is inside the window;
  * its wraplength follows the form's width (it does not stay one line);
  * the canvas scrollregion equals its bbox (no unreachable region).
"""
import sys

sys.path.insert(0, r"C:\Users\justc\OneDrive\Desktop\SNIper\HookIP")
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                      # noqa: E402
import time                                               # noqa: E402

from hookip import app as appmod, diagui                  # noqa: E402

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


def settle_quiet(root, ticks=3, max_ms=1500):
    """Update until the window stops changing - a fixed count is a guess.

    Tk applies canvas/label geometry over several idle passes (and the form
    re-syncs its scrollregion 40-120 ms after a resize), so asserting after
    N calls is a race: the same check passed and failed run to run.
    """
    import time as _t
    prev, stable, start = None, 0, _t.monotonic()
    while _t.monotonic() - start < max_ms:
        root.update_idletasks()
        root.update()
        # the WINDOW size plus the form's own height: the second is what
        # actually changes as a re-layout lands
        cur = (root.winfo_width(), root.winfo_height(),
               int(root.winfo_reqheight()))
        # also watch the form's own height, which is what changes
        if cur == prev:
            stable += 1
            if stable >= ticks:
                return
        else:
            stable = 0
        prev = cur
        # let the event loop breathe so a pending after() can fire
        time.sleep(0.016)


class FakeCtl:
    def __init__(self, st):
        self._st = st

    def status(self):
        return self._st

    def state(self):
        return "granted"


# every reason failure_text() can produce, plus the longest one
STATES = {
    "timeout": "TimeoutError: timed out",
    "refused": "ConnectionRefusedError(10061, 'refused')",
    "dns": "URLError: [Errno 11001] getaddrinfo failed",
    "cut": "response cut after the headers (ConnectionResetError)",
    "captcha": "not JSON (intercepted?): <html>Sign in</html>",
    "401": "HTTP 401 permission denied",
    "missing": "HTTP 404 PGRST205 table not found",
    "json": "unexpected JSON reply: {'code': '23502'}",
}

# how long is the worst case? (a gate on the fixture itself)
worst = max((len(diagui.status_text(FakeCtl(
    {"state": "granted", "queued": 145, "blocked": False, "failed": 3,
     "active": True, "mode": "now", "last_error": e}))) for e in STATES.values()))
check("the fixture covers a genuinely long message", worst > 150,
      f"longest is {worst} chars")

root = tk.Tk()
root.geometry("820x700+40+40")
win = appmod.App(root)
root.deiconify()
root.lift()
for _ in range(6):
    root.update_idletasks()
    root.update()
win._ensure_settings_built()
for tab in win.nb.tabs():
    if "etting" in str(win.nb.tab(tab, "text")):
        win.nb.select(tab)
        break
for _ in range(10):
    root.update_idletasks()
    root.update()

lbl = getattr(win, "_diag_status", None)
canvas = getattr(win, "_settings_canvas", None)
check("the Settings tab exposes a status label", lbl is not None)
check("the Settings tab exposes its scroll canvas", canvas is not None)

if lbl is not None and canvas is not None:
    for name, err in STATES.items():
        setattr(win, "diag", FakeCtl({"state": "granted", "queued": 145,
                            "blocked": False, "failed": 3, "active": True,
                            "mode": "now", "last_error": err}))
        win._diag_refresh_row()
        for _ in range(6):
            root.update_idletasks()
            root.update()
        right = lbl.winfo_x() + lbl.winfo_width()
        win_w = root.winfo_width()
        check(f"the {name} failure text stays inside the window",
              right <= win_w, f"right={right} window={win_w}")
        text = str(lbl.cget("text"))
        check(f"the {name} text is actually rendered",
              len(text) > 40, text[:40])

    # a single-line Label ignores the row width entirely: its requested
    # width is the whole sentence. THAT is the defect, and it is what a
    # fixed wraplength or a missing fit call brings back.
    for name, err in list(STATES.items())[:3]:
        setattr(win, "diag", FakeCtl({"state": "granted", "queued": 145,
                            "blocked": False, "failed": 3, "active": True,
                            "mode": "now", "last_error": err}))
        win._diag_refresh_row()
        for _ in range(6):
            root.update_idletasks()
            root.update()
        row_w = lbl.master.winfo_width()
        check(f"the {name} label wraps to the row, not to one line",
              lbl.winfo_reqwidth() <= row_w,
              f"label asks for {lbl.winfo_reqwidth()} px, row is {row_w} px")

    # the wrap must follow the form, not stay at one fixed number
    widths = (720, 820, 1100, 1400)
    seen = {}
    for w in widths:
        root.geometry(f"{w}x700")
        settle_quiet(root)
        seen[w] = int(float(lbl.cget("wraplength")))
        right = lbl.winfo_x() + lbl.winfo_width()
        check(f"at {w}px the status stays inside the window",
              right <= root.winfo_width(), f"right={right}")
        # POLL FOR AGREEMENT, bounded: the canvas re-syncs its scrollregion
        # 40-120 ms after a resize and a reflow can shift it again, so a
        # single sample is a race (this check passed and failed run to run).
        _t0 = time.time()
        sr, bb = [], None
        while time.time() - _t0 < 4.0:
            sr = str(canvas.cget("scrollregion")).split()
            bb = canvas.bbox("all")
            if bb is not None and len(sr) == 4 and \
                    abs(int(float(sr[2])) - bb[2]) <= 2 and \
                    abs(int(float(sr[3])) - bb[3]) <= 2:
                break
            root.update_idletasks()
            root.update()
            time.sleep(0.02)
        check(f"at {w}px the scroll region matches the form",
              bb is not None and len(sr) == 4
              and abs(int(float(sr[2])) - bb[2]) <= 2
              and abs(int(float(sr[3])) - bb[3]) <= 2,
              f"region={sr} bbox={bb}")
    check("the wrap width follows the window",
          len(set(seen.values())) >= 3, str(seen))
    check("a narrow window wraps more than a wide one",
          seen[720] < seen[1400], str(seen))

# ---- section headers must not crowd the block above them -------------
# With pady=0 a header sat flush against the previous block (measured:
# "Excluded domains" began 2 px under the exclusions box), so each section
# read as a label of the row above it.
frames = []
for _k in ((canvas.winfo_children() if canvas is not None else [])
           + [getattr(win, "_settings_left_grid", None),
              getattr(win, "_settings_right_grid", None)]):
    if _k is None or not hasattr(_k, "winfo_children"):
        continue
    if isinstance(_k, tk.Frame) and _k not in frames:
        frames.append(_k)
form = frames[0] if frames else None
if form is not None:
    root.geometry("820x700")
    for _ in range(6):
        root.update_idletasks()
        root.update()
    headers = []
    for fr in frames:
        headers += [w for w in fr.winfo_children()
                    if isinstance(w, tk.Label)
                    and str(w.cget("fg")).lower() == appmod.ACCENT.lower()]
    check("the form has its section headers", len(headers) >= 4,
          f"{len(headers)} found")

    def grid_info(w):
        return w.grid_info()

    tight = []
    for h in headers:
        row = int(grid_info(h).get("row", 0))
        if row == 0:
            continue
        above = [w for w in form.winfo_children()
                 if w.winfo_ismapped()
                 and int(grid_info(w).get("row", -99)) == row - 1]
        for a in above:
            gap = (h.winfo_y()) - (a.winfo_y() + a.winfo_height())
            if gap < 8:
                tight.append((str(h.cget("text"))[:24], gap))
    check("every section header has room above it", not tight, str(tight))

# ---- two widgets must never be gridded into the same slot -------------
# Both columns of this form share ONE grid, so a right-column row number
# that collides with a left-column row is not an error Tk reports - the
# second widget is simply drawn over the first. Measured: "App behavior"
# was numbered row 1 (left column's "Local port") and was painted straight
# over "Connection & protection" at y=2 instead of below it. Seeing both
# headers at once is the observable symptom.
if form is not None:
    slots = {}
    for w in form.winfo_children():
        try:
            gi = w.grid_info()
        except tk.TclError:
            continue
        row, col = int(gi.get("row", -1)), int(gi.get("column", -1))
        span = int(gi.get("columnspan", 1))
        if row < 0:
            continue
        for c in range(col, col + span):
            slots.setdefault((row, c), []).append(w)
    clashes = [k for k, v in slots.items()
               if sum(1 for w in v if w.winfo_ismapped()) > 1]
    check("no two widgets share a grid slot", not clashes,
          str([(r, c) for r, c in clashes]))

    # and the headers must read in order, each below the previous one
    heads = [w for w in form.winfo_children()
             if isinstance(w, tk.Label)
             and str(w.cget("fg")).lower() == appmod.ACCENT.lower()]
    tops = sorted(w.winfo_y() for w in heads[:5])
    check("the section headers are stacked, not overlaid",
          len(set(tops)) == len(tops) and tops == sorted(tops),
          str(tops))

try:
    root.destroy()
except Exception:                                          # noqa: BLE001
    pass

print(f"\nSummary: {TOTAL - len(FAILED)}/{TOTAL} passed")
if FAILED:
    sys.exit(1)
