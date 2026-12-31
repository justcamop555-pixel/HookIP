"""ASCII-art loading animation for the Start sequence.

WHAT IT SHOWS, and why: HookIP's whole job is to read the browser's TLS
ClientHello, find the server name inside it, and hand the network a
handshake SPLIT into small pieces - so a DPI filter that watches for a
hostname in one TCP segment sees fragments and cannot reassemble it. The
animation draws exactly that pipeline, left to right:

    browser  --hello-->  HookIP (split)  --pieces-->  the DPI filter

with the hostname progressively cut (`api|.school|.example.edu`) while the
filter only ever gets the pieces, never the name.

Pure functions, no Tk: `render(step)` returns one frame as text. The app
owns the timer; this module owns the picture, so the art is testable
without a display (every frame is ASCII-only and the same width, and the
cut pieces always re-join to the whole hostname).
"""

# One fixed-size picture: a Tk label in a monospace font never re-flows.
WIDTH = 64
# 13 LINES, not 12: the render() list has 13 entries (header, bar, blank,
# 3 box lines, blank, hello, name, filter, blank, CAPTION). HEIGHT=12 cut
# the list at the filter line, so the caption line - "reading the
# ClientHello" / "splitting the server name" / "ready..." - was NEVER
# displayed (the only reason nobody noticed is that it was the last line
# of a monospace label).
HEIGHT = 14
HOST = "api.school.example.edu"
# 24 frames, not 14: at 70 ms a pass of 14 frames was a 1 s slideshow
# whose bar crawled 7 % per frame (a visible jump), and it spent 14 %
# of its frames already at 100 %. 24 frames at 80 ms is the same ~1.7 s
# with half the step size - the bar moves 3-5 % a frame.
FRAMES = 24          # one animation pass
# Which rendered LINE is which colour, shared by every painter (the launch
# splash and the in-app Start overlay). 1-based line numbers; "dim" is the
# caption. Keeping it here means a change to the art cannot leave a
# painter colouring the wrong line.
TAG_LINES = {"hdr": (1, 1), "bar": (2, 2), "data": (9, 10),
             "dim": (13, 13), "detail": (14, 14)}
# The last frame that still says "starting", not "ready": the splash must
# never claim it is ready while the app is still being built.
LAST_PROGRESS_STEP = FRAMES - 2


def _bar(frac, width=22):
    """[#######>..........] - the '>' head is the loading cursor."""
    frac = 0.0 if frac < 0.0 else (1.0 if frac > 1.0 else frac)
    n = int(round(frac * width))
    if n <= 0:
        return "[" + "." * width + "]"
    if n >= width:
        return "[" + "#" * width + "]"
    return "[" + "#" * (n - 1) + ">" + "." * (width - n) + "]"


def _cuts_step(step, host=HOST):
    """How many cuts frame `step` shows: ONE MORE per frame, none repeated.

    The pass is `FRAMES` frames long and the hostname has `len-1` cut
    positions, so a plain `step` ramp is already one cut per frame - and
    clipped so the LAST frame always shows the fully split name. The old
    form rounded `frac * (len-1)` independently of the frame index, which
    produced duplicate frames (frame 0 and 1 both whole, then a repeated
    cut mid-pass) inside a 24-frame animation, i.e. a visible stutter."""
    n = len(host) - 1
    step = max(0, int(step))
    if step >= FRAMES - 1:
        return n
    return min(n, step)


def _cut_points(k):
    """The first k cut positions (between characters), in a FIXED order.

    A fixed order is what makes the animation look like one handshake
    being cut finer step by step instead of a new random cut each frame
    (the app also splits at a random point per connection - here it must
    be stable so the user can read it)."""
    slots = list(range(1, len(HOST)))
    # deterministic shuffle: xorshift, no RNG state to leak into the app
    x = 0x9E3779B9
    for i in range(len(slots) - 1, 0, -1):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        j = x % (i + 1)
        slots[i], slots[j] = slots[j], slots[i]
    return sorted(slots[:max(0, min(k, len(slots)))])


def _pieces_py(k, host=HOST):
    """The hostname cut at the first k positions - the pieces the filter
    gets to see. ''.join(pieces(k)) is always `host`."""
    cuts = [0] + _cut_points(k) + [len(host)]
    return [host[a:b] for a, b in zip(cuts, cuts[1:]) if b > a]


def pieces(k, host=HOST):
    """Rust-served pieces with the pure-Python implementation as fallback."""
    if isinstance(k, int) and isinstance(host, str):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.ascii_pieces(k, host)
                if isinstance(got, list):
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _pieces_py(k, host)


def _caption_py(frac):
    """What the start is doing, in plain words."""
    if frac < 0.22:
        return "reading the ClientHello"
    if frac < 0.55:
        return "splitting the server name"
    if frac < 0.80:
        return "opening the tunnel"
    if frac < 1.0:
        return "wiring the system proxy"
    return "ready - fragmented handshakes on"


def caption(frac):
    """Rust-served caption with the pure-Python implementation as fallback."""
    # Coerce only real numbers in Rust: `float("0.5")` would make a string
    # succeed through the DLL while the Python fallback raises TypeError.
    if isinstance(frac, (int, float)):
        try:
            from . import rustcore
            if rustcore.available():
                got = rustcore.ascii_caption(frac)
                if isinstance(got, str):
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _caption_py(frac)


def _detail_py(frac, extra=None):
    """WHAT the caption is doing, with the exact step.

    The caption alone ("opening the tunnel") says nothing about progress,
    and a 69 % bar says nothing about the work. This line carries the real
    stage detail the app reports (the listeners bound, the probe host, the
    system-proxy mechanism) and degrades to an honest step list when the
    caller has no detail to give - so the same picture reads correctly on
    launch, in the Start overlay and in a bug-report screenshot.

    THE NOTE GETS THE ROOM THE STAGE LEAVES, and it is never cut
    mid-word. The generic stage line is 47-51 characters of the 51-column
    field, so `(stage + "  |  " + note)[:51]` left the caller with
    four characters of its own note - "log - session file attached -
    encrypted  |  ui" (measured): a second, verified label silently cut to
    a fragment. When there is no honest room for both, the caller's note
    wins: it is the one that describes THIS launch.
    """
    stage = _STAGE_DETAIL[0][1]
    for edge, text in _STAGE_DETAIL:
        if frac < edge:
            stage = text
            break
    note = " ".join(str(extra or "").split())
    if not note:
        return stage[:DETAIL_ROOM]
    joiner = "  |  "
    room = DETAIL_ROOM - len(joiner)
    if len(note) + len(stage) <= room:
        return stage + joiner + note
    # not both: the note describes this launch, the stage describes every
    # launch - drop the stage and keep the note whole if it can stand on
    # its own, otherwise cut the STAGE so the note survives
    if len(note) <= DETAIL_ROOM:
        return note[:DETAIL_ROOM]
    keep = max(0, room - min(len(note), room // 2))
    return (stage[:keep].rstrip() + joiner + note)[:DETAIL_ROOM]


def detail(frac, extra=None):
    """Rust-served detail with the pure-Python implementation as fallback."""
    if isinstance(frac, (int, float)):
        try:
            from . import rustcore
            if rustcore.available():
                note = str(extra or "")
                got = rustcore.ascii_detail(frac, note)
                if isinstance(got, str):
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _detail_py(frac, extra)


DETAIL_ROOM = WIDTH - 13      # "    " indent + the stage column
# (upper bound of the progress fraction, the step being done) - every
# string fits in DETAIL_ROOM so a fixed step is never cut mid-word.
# THE STAGE LABELS ARE SHORT ON PURPOSE. The caller's live note (what the
# app is doing RIGHT NOW) shares this 51-column line with them, and the
# old 45-character labels left it 6 characters - so `detail()` had to
# throw the stage away to keep the note whole ("3 DoH ok" replaced the
# whole caption, measured). A label is a step name, not a sentence: the
# note is the part that describes this launch, and it must fit beside.
_STAGE_DETAIL = (
    (0.22, "handshake  -  hello read"),
    (0.40, "splitter  -  name in pieces"),
    (0.55, "log  -  attached  -  encrypted"),
    (0.70, "listener  -  loopback bound"),
    (0.80, "dns  -  DoH probed  -  primed"),
    (DETAIL_ROOM + 1.0, "system  -  Windows -> HookIP"),
)
READY_DETAIL = "proxy up  -  exclusions honoured  -  Stop restores it"


# STAGE WEIGHTS, not a linear ramp: the real start-up is dominated by
# the widget build, so a linear bar made the first three captions flash
# past and the last one sit still for half the animation. Each stage owns
# a slice of the bar that matches how long it actually takes.
_STAGE_SHARE = (0.10, 0.22, 0.34, 0.62, 0.84, 1.0)


def _stage_frac(frac):
    """Map the linear frame fraction onto the weighted progress bar."""
    frac = max(0.0, min(1.0, frac))
    # every stage gets an equal NUMBER of frames, every edge its real share
    seg = frac * (len(_STAGE_SHARE) - 1)
    k = min(len(_STAGE_SHARE) - 2, int(seg))
    lo, hi = _STAGE_SHARE[k], _STAGE_SHARE[k + 1]
    return lo + (hi - lo) * (seg - k)


def _display_host(host):
    """Sanitize line-breaking/control chars without changing char count.

    The frame contract is exactly WIDTH x HEIGHT lines; a raw CR/LF or
    Unicode line separator in a host name would otherwise break the box.
    Spaces keep the cut offsets and piece join identical."""
    if not isinstance(host, str):
        return host
    return "".join(
        " " if (ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f
                or c in "\u2028\u2029") else c
        for c in host)


def _render_py(step, host=HOST, extra=None):
    """One frame of the animation, ASCII only, exactly WIDTH x HEIGHT."""
    host = _display_host(host)
    frac = max(0.0, min(1.0, step / float(FRAMES - 1)))
    # ONE BLADE PER FRAME. The spinner used to sit on the same blade for
    # whole slots, and during Start the overlay repaints that same step
    # several times (the 90 ms tick, a stage note, the pre-apply pass), so
    # it read as frozen. A blade per step means every repaint shows motion.
    spin = "|/-\\"[int(step) % 4]
    cuts = _cuts_step(step, host)
    _p = _pieces_py(cuts, host)
    if len(_p) <= 3:
        shown = " + ".join('"' + p + '"' for p in _p)
    else:
        # the point of the whole exercise: the filter is left holding
        # pieces, never the name
        shown = ('"' + _p[0] + '" + "' + _p[1] + '" + ... (%d pieces)'
                 % len(_p))
    if frac >= 0.8:
        shown += "  no name"
    shown = shown[:WIDTH - 11]
    hello = "16 03 01 02 00 01 00 01 fc 03 03"
    if frac >= 0.5:
        hello = "16 03 01 | 02 00 | 01 00 | fc 03 03     (split)"
    lines = [
        "  %s  HookIP  /  SNI fragmentation" % spin,
        "  %s  %3d%%" % (_bar(_stage_frac(frac)),
                      int(round(_stage_frac(frac) * 100))),
        "",
        "       .-----------.      .-----------.      .-----------.",
        "       |  browser  | ---> |  HookIP   | ---> |  the DPI  |",
        "       |  hello    |      |  split    |      |  filter   |",
        "       '-----------'      '-----------'      '-----------'",
        "",
        "  hello   " + hello,
        "  name    " + "|".join(_p)[:WIDTH - 10],
        "  filter  " + shown,
        "",
        "  > " + _caption_py(frac),
        "    " + (_detail_py(frac, extra) if frac < 1.0 else READY_DETAIL),
    ]
    out = [(ln[:WIDTH]).ljust(WIDTH) for ln in lines]
    while len(out) < HEIGHT:
        out.append(" " * WIDTH)
    return "\n".join(out[:HEIGHT])


def render(step, host=HOST, extra=None):
    """Rust-served frame with the pure-Python implementation as fallback."""
    if isinstance(step, int) and isinstance(host, str):
        try:
            from . import rustcore
            if rustcore.available():
                note = str(extra or "")
                got = rustcore.ascii_render(step, host, note)
                if isinstance(got, str):
                    return got
        except Exception:      # noqa: BLE001 - Rust core is optional
            pass
    return _render_py(step, host, extra)
