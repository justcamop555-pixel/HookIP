"""A scaled laptop must never launch a window taller than its screen.

Reported: "fix gui layout. i cant see beyond" - on a small, scaled
display the window ran past the bottom edge and there was nothing to
scroll it with.

The window geometry Tk applies is in LOGICAL units (physical / scale).
GetMonitorInfoW reports the work area in PHYSICAL ones, so every plan
built from it believed a 150% laptop had 1.5x the room it really has.
Measured on the OLD path: a 1366x768 panel at 150% (485 logical px for
Tk) produced a 668 px launch, so the bottom of the app was off-screen.
At 100% the two boxes are identical, which is why a developer machine
never showed it.
"""
import sys

import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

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


def launch_h(plan):
    """Height of the geometry the app will actually open with."""
    geo = appmod._fit_window(plan, "")
    return int(geo.split("x")[1].split("+")[0].split("-")[0])


# THE PROFILE'S CONTRACT: work_* are the LOGICAL pixels Tk uses.
CASES = (
    # label,                       work_w, work_h, scale, physical panel h
    ("1366x768 laptop at 150%",      910,    485,    1.5,  768),
    ("1366x768 laptop at 125%",     1092,    582,    1.25, 768),
    ("900px panel at 150%",         1280,    573,    1.5,  900),
    ("900px panel at 125%",         1536,    688,    1.25, 900),
    ("1920x1080 at 150%",           1280,    693,    1.5,  1080),
    ("1920x1080 at 100%",           1920,   1040,    1.0,  1080),
    ("4K at 150%",                  2560,   1413,    1.5,  2160),
)
for label, ww, wh, sc, phys in CASES:
    plan = appmod._display_profile(ww, wh, sc, False)
    got = launch_h(plan)
    check(f"display: {label} launches a window that fits the screen",
          got <= wh, f"{got} px launched on {wh} logical px")
    check(f"display: {label} keeps a usable minimum",
          plan["min_h"] <= wh and plan["min_h"] >= 360,
          f"min_h {plan['min_h']} vs {wh}")

# A wide, tall screen still gets the FULL dashboard - the unit fix must not
# push every scaled display into the compact layout.
for label, ww, wh, sc in (("2560x1400 at 100%", 2560, 1400, 1.0),
                          ("4K at 150%", 2560, 1413, 1.5)):
    plan = appmod._display_profile(ww, wh, sc, False)
    check(f"display: {label} keeps the full dashboard", not plan["compact"],
          f"compact={plan['compact']}")

# THE UNIT CONVERSION ITSELF: a physical panel height on a scaled display
# must reach the plan as physical / scale, never as the raw number.
p = appmod._display_profile(int(1366 / 1.5), int(728 / 1.5), 1.5, False)
check("display: the physical work area is halved again -> Tk's own units",
      p["logical_h"] == int(728 / 1.5),
      f"logical_h {p['logical_h']} vs {int(728 / 1.5)}")

# and 100% must be untouched: the two boxes are identical there.
p100 = appmod._display_profile(1920, 1032, 1.0, False)
check("display: 100% scaling is unchanged by the unit fix",
      p100["logical_h"] == 1032 and p100["default_h"] == 680,
      f"{p100['logical_h']} / {p100['default_h']}")

print(f"Summary: {TOTAL - len(FAILED)}/{TOTAL} passed")
sys.exit(1 if FAILED else 0)
