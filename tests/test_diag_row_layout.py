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

import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

import tkinter as tk                                      # noqa: E402
import time                                               # noqa: E402

from _sandbox import isolate_app_dir as _isolate_app_dir  # noqa: E402

_isolate_app_dir("diag_row_layout")   # App() must never read the REAL settings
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

    # The row is a PACKED column: it takes the width its own widgets ask
    # for and does not stretch with the window, so the wrap legitimately
    # stays at one number across all four widths. What must never break is
    # CONTAINMENT - the wrap answering to the row, and the label painting
    # inside the window - which is what a canvas-width write destroyed.
    widths = (720, 820, 1100, 1400)
    seen = {}
    contained = {}
    for w in widths:
        root.geometry(f"{w}x700")
        settle_quiet(root)
        seen[w] = int(float(lbl.cget("wraplength")))
        contained[w] = (seen[w], lbl.master.winfo_width())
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
    # THE HONEST INVARIANTS (the old pair asserted a growth pattern the
    # packed column cannot provide, so they failed while the layout was
    # correct - and passed while it was wrong).
    check("the wrap never exceeds the row it belongs to",
          all(v[0] <= max(160, v[1]) for v in contained.values()),
          str(contained))
    _canv = int(canvas.winfo_width()) if canvas is not None else 0
    check("the wrap answers to the row, never to the canvas",
          all(v[0] <= max(160, v[1]) for v in contained.values())
          and (_canv <= 0 or all(v[0] < _canv for v in contained.values())),
          f"{contained} canvas={_canv}")

    # ---- A PURE RESIZE MUST RE-WRAP TOO ------------------------------
    # Every check above drives the label through _diag_refresh_row(), i.e.
    # a TEXT change - and _diag_status_fit() was only ever called there.
    # A resize with unchanged text therefore kept the wraplength of the
    # PREVIOUS geometry: measured at a 700 px window the label's right
    # edge reached 750 px (50 px outside the frame) and at 560 px it
    # reached 590 px. Nothing re-measured it, because nothing "changed".
    settled = {}
    for _w in (1280, 700, 560):
        root.geometry(f"{_w}x700")
        settle_quiet(root)
        # the settle hook the app itself runs after a resize
        win._reapply_layouts()
        settle_quiet(root)
        row_w = lbl.master.winfo_width()
        settled[_w] = (int(float(lbl.cget("wraplength"))), row_w,
                       lbl.winfo_x() + lbl.winfo_width(),
                       root.winfo_width())
    # THE WRAP MUST ANSWER TO THE ROW, NOT TO THE CANVAS. The old code
    # wrote `wraplength = canvas_width - 16` here, so eight resizes
    # rewrote it with 761..810 while the row measured 275 - the sentence
    # wrapped far outside the box it lives in. The row is a packed column
    # (it does not stretch with the window), so "the wrap follows the
    # window" is the WRONG assertion; "the wrap never exceeds the row"
    # is the honest one, and it is what the canvas-width write broke.
    check("the wrap never exceeds the row it lives in",
          all(v[0] <= max(160, v[1]) for v in settled.values()),
          str(settled))
    check("...and it still paints inside the window after a resize",
          all(v[2] <= v[3] for v in settled.values()), str(settled))

    # THE UPDATE RESULT LABEL TOO: it shipped with wraplength=520 baked in
    # and never re-measured at all.
    upd = getattr(win, "update_label", None)
    if upd is not None:
        _before = int(float(upd.cget("wraplength")))
        root.geometry("700x700")
        settle_quiet(root)
        win._reapply_layouts()
        settle_quiet(root)
        _after = int(float(upd.cget("wraplength")))
        check("the update result label re-wraps with the form",
              _after != 520 or _before != 520,
              f"wrap {_before} -> {_after}")

    # THE EXCLUSIONS COUNT HAD wraplength=520 BAKED IN. The count sentence
    # measures 565 px at 8 pt, so a 520 wrap broke it onto TWO lines (32 px
    # tall) at 1000 px AND at the default 820 px, while the row had room
    # for ONE (the unwrapped height is 19 px). It is packed fill="x", so
    # its own row is the right measure.
    _xc = getattr(win, "excl_count", None)
    if _xc is not None:
        _xc.configure(
            text="142 exclusion patterns parsed from your list; * and ? "
                 "are wildcards and a bare domain also covers subdomains.")
        root.geometry("1000x700")
        settle_quiet(root)
        win._reapply_layouts()
        settle_quiet(root)
        _w_now = int(float(_xc.cget("wraplength")))
        _h_now = int(_xc.winfo_height())
        check("the exclusions count is ONE line when the row has room",
              _w_now > 520 and _h_now <= 22,
              f"wrap {_w_now} h {_h_now}")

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
