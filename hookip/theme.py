"""Windows 7 Aero-inspired theme: palette and generated button artwork.

HookIP used to ship a flat dark palette.  This module is the single source
of the light Aero glass look: the colour tokens shared by the main window,
dialogs, tooltips and docs, plus a small dependency-free PNG renderer that
draws the glossy, crisp square-cornered button faces used by the real Tk
widgets.

Why render button faces at run time instead of loading fixed PNGs?
  * Tk's Button draws the label itself; a fixed-size bitmap would clip
    translated/Dpi-scaled labels or break the header's label-driven fit.
  * The renderer draws a face at the EXACT pixel size Tk already requested
    for that button (same width/height as the classic widget), so layout,
    header reflow and the Settings row rhythm are unchanged.
  * The exact same renderer is exported to PNG files under assets/aero/
    by packaging/gen_aero_assets.py (button face sheets, logo masters).
"""
from __future__ import annotations

import base64
import math
import struct
import tkinter as tk
import zlib

# ---------------------------------------------------------------------------
# Palette (Windows 7 Aero-inspired: cool glass blues, white panels, glossy
# blue selection, deep blue glass stat cards).  Every text token below was
# checked for >= 4.5:1 contrast against the surface it is used on; the
# regression gate lives in tests/test_aero_theme.py and test_app_logic.py.
# ---------------------------------------------------------------------------
BG = "#dcebfa"                 # window chrome
HEADER_BG = "#e2effc"          # glassy header band
PANEL = "#ffffff"              # content panes / cards
PANEL_ALT = "#d6e7f8"          # chips, headings, neutral buttons
PANEL_ALT_HOVER = "#eaf4ff"
HEADER_CHIP_BG = "#cfe4f8"     # port / status chips on the header
FIELD_BG = "#ffffff"           # editable fields
LOG_BG = "#fbfdff"             # log / table / FAQ reading surface
BORDER = "#8fb3d9"
BORDER_SOFT = "#c4dcf3"
FIELD_BORDER = "#7aa7d6"       # search/entry edge (never the accent)
TAB_BG = "#c9dff5"             # unselected notebook tab
TAB_SEL_BG = "#ffffff"         # selected notebook tab (raised, white)

ACCENT = "#1b5fae"             # Aero blue, readable as text on white
FG = "#123150"                 # primary ink
MUTED = "#4a6483"              # secondary ink
OK = "#126a37"
WARN = "#8a5200"
ERR = "#a8231d"
INFO = "#1a5b9e"               # DoH / links
TEAL = "#0b6668"               # resolved IPs
DIM = "#506279"                # per-connection bookkeeping
TS = "#445a72"                 # timestamps
OK_SOFT = "#1a7240"            # breathing running pill (second phase)
WARN_HI = "#ffe08a"            # kept for compatibility (search-hit uses HIT_*)
HIT_BG = "#fff1b8"             # Find highlight
HIT_FG = "#6e4300"

# Selection highlight in every text pane, table and dropdown.
SELECT_BG = "#b7d9fb"
SELECT_FG = "#08233f"

# Header action buttons carry WHITE text: these tones stay >= 4.5:1.
BTN_OK = "#1c753a"
BTN_OK_HI = "#247f43"
BTN_ERR = "#a8231d"
BTN_ERR_HI = "#bf3a35"

# Dashboard stat cards: deep Aero blue glass, white numbers.
CARD_BG = "#1b4a78"
CARD_START = "#123653"         # launch-bloom first shade
CARD_FG = "#eef7ff"
CARD_MUTED = "#cfe5f8"
CARD_OK = "#9df2b8"
CARD_WARN = "#ffe08a"
CARD_ERR = "#ffc2ba"

# Throughput graph (plain lines, never a gradient band).
SPARK_BASE = "#c8dbee"
SPARK_MID = "#dce9f6"

# Scrollbars (plain ttk elements - never image-element scrollbars).
SCROLL_THUMB = "#cfe2f5"
SCROLL_TROUGH = "#eef5fc"
SCROLL_HOVER = "#b7d3ef"
SCROLL_ARROW = "#2d4f75"

# Tooltips and dialogs.
TOOLTIP_BG = "#f7fbff"
TOOLTIP_FG = "#0f2c4a"
TOOLTIP_BORDER = "#7aa7d6"


# ---------------------------------------------------------------------------
# Minimal PNG writer (stdlib only; RGBA, 8-bit).
# ---------------------------------------------------------------------------
def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


def png_from_rows(width: int, height: int, rows: list[bytes]) -> bytes:
    """Encode RGBA rows (each ``width * 4`` bytes) as a PNG file."""
    raw = bytearray()
    for row in rows:
        raw.append(0)               # filter type 0 (None)
        raw.extend(row)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 6))
            + _png_chunk(b"IEND", b""))


def _hex_rgb(value: str) -> tuple[int, int, int]:
    v = value.lstrip("#")
    return int(v[0:2], 16), int(v[2:4], 16), int(v[4:6], 16)


def _mix(a: tuple[int, int, int], b: tuple[int, int, int],
         t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (int(round(a[0] + (b[0] - a[0]) * t)),
            int(round(a[1] + (b[1] - a[1]) * t)),
            int(round(a[2] + (b[2] - a[2]) * t)))


# ---------------------------------------------------------------------------
# Glossy Aero button faces.
# ---------------------------------------------------------------------------
# kind -> palette of the NORMAL state; hover/pressed/disabled derive from it.
_BUTTON_PALETTES: dict[str, dict[str, str | float]] = {
    # Saturated faces carry WHITE labels, so their top/mid tones are dark
    # enough that even the glossy upper half of the text band stays
    # >= 4.5:1 (normal AND hover) - see tests/test_aero_theme.py.
    "primary": {"top": "#2a7442", "mid": "#195f32", "bottom": "#0e4821",
                "border": "#09381b", "gloss": 0.24, "hover_mix": 0.05},
    "danger": {"top": "#b63a34", "mid": "#8d1f1a", "bottom": "#6c1512",
               "border": "#5a100e", "gloss": 0.26, "hover_mix": 0.08},
    "amber": {"top": "#8f5709", "mid": "#724407", "bottom": "#5b3404",
              "border": "#4a2a03", "gloss": 0.22, "hover_mix": 0.04},
    "glass": {"top": "#ffffff", "mid": "#dcecfb", "bottom": "#b6d4f1",
              "border": "#6a9fd3", "gloss": 0.46},
    "secondary": {"top": "#f4faff", "mid": "#cfe4f8", "bottom": "#a9cbec",
                  "border": "#6a9fd3", "gloss": 0.34},
}
_BUTTON_DISABLED = {"top": "#d3dde8", "mid": "#b9c5d2", "bottom": "#a3b0be",
                    "border": "#8b98a6", "gloss": 0.0}

_FACE_CACHE: dict[tuple[str, int, int, str], bytes] = {}


def button_face_png(kind: str, width: int, height: int,
                    state: str = "normal") -> bytes:
    """A square-cornered glossy Aero button face PNG of the exact size.

    The face is fully opaque right to its four corners: Tk's Button paints
    its own rectangular background behind the image, so a rounded face
    left visible square corners in the button's `bg` colour (a two-layer
    look). Square faces cover the widget rect edge to edge.
    """
    kind = kind if kind in _BUTTON_PALETTES else "glass"
    state = state if state in ("normal", "hover", "pressed", "disabled") \
        else "normal"
    width = max(8, int(width))
    height = max(8, int(height))
    key = (kind, width, height, state)
    cached = _FACE_CACHE.get(key)
    if cached is not None:
        return cached

    pal = _BUTTON_DISABLED if state == "disabled" else _BUTTON_PALETTES[kind]
    top = _hex_rgb(str(pal["top"]))
    mid = _hex_rgb(str(pal["mid"]))
    bottom = _hex_rgb(str(pal["bottom"]))
    border = _hex_rgb(str(pal["border"]))
    gloss_max = float(pal["gloss"])
    if state == "hover" and state != "disabled":
        hm = float(pal.get("hover_mix", 0.16))
        top = _mix(top, (255, 255, 255), hm)
        mid = _mix(mid, (255, 255, 255), hm * 0.625)
        bottom = _mix(bottom, (255, 255, 255), hm * 0.375)
        border = _mix(border, (255, 255, 255), hm * 0.75)
    elif state == "pressed":
        top = _mix(top, (0, 0, 0), 0.12)
        mid = _mix(mid, (0, 0, 0), 0.09)
        bottom = _mix(bottom, (0, 0, 0), 0.06)
        border = _mix(border, (0, 0, 0), 0.15)

    w, h = width, height
    top_edge = _mix(border, (255, 255, 255),
                    0.55 if state not in ("pressed", "disabled") else 0.18)
    bot_edge = _mix(border, (0, 0, 0), 0.28)
    side = bytes((border[0], border[1], border[2], 255))

    rows: list[bytes] = []
    for y in range(h):
        t = y / float(max(1, h - 1))
        if t <= 0.52:
            base = _mix(top, mid, t / 0.52)
        else:
            base = _mix(mid, bottom, (t - 0.52) / 0.48)
        gloss = 0.0
        if gloss_max > 0.0 and state in ("normal", "hover"):
            gy = t
            if gy < 0.5:
                gloss = gloss_max * (1.0 - gy / 0.5) ** 1.35
        rowc = _mix(base, (255, 255, 255), gloss) if gloss > 0 else base
        inner_hl = _mix(rowc, (255, 255, 255), 0.42)
        if y == 0:
            midc = top_edge
        elif y == h - 1:
            midc = bot_edge
        elif y == 1 and state not in ("pressed", "disabled"):
            midc = inner_hl
        elif y == h - 2:
            midc = _mix(rowc, (0, 0, 0), 0.10)
        else:
            midc = rowc

        # Edge-to-edge opaque square face with a 1 px glass bezel.
        row = bytearray(bytes((midc[0], midc[1], midc[2], 255)) * w)
        if 1 <= y <= h - 2:
            row[0:4] = side
            row[(w - 1) * 4:w * 4] = bytearray(side)
        rows.append(bytes(row))

    data = png_from_rows(w, h, rows)
    _FACE_CACHE[key] = data
    return data


# ---------------------------------------------------------------------------
# Tk helpers: wrap an existing classic tk.Button in an Aero face image
# without changing its requested size/layout footprint.
# ---------------------------------------------------------------------------
_HEADER_PAD_X = 13


def _photo(widget: tk.Misc, png: bytes) -> tk.PhotoImage:
    return tk.PhotoImage(master=widget,
                         data=base64.b64encode(png).decode("ascii"))


def _kind_for_button(btn: tk.Button) -> str:
    try:
        bg = str(btn.cget("bg")).lower()
    except Exception:      # noqa: BLE001 - cosmetic only
        bg = ""
    if bg == BTN_OK.lower():
        return "primary"
    if bg in (BTN_ERR.lower(), "#33202a"):
        return "danger"
    if bg == WARN.lower():
        return "amber"
    return "glass"


def _header_kind(btn: tk.Button, key: str) -> str:
    if key == "restore":
        return "glass"
    try:
        bg = str(btn.cget("bg")).lower()
    except Exception:      # noqa: BLE001
        bg = ""
    if bg == WARN.lower():
        return "amber"
    if bg == BTN_ERR.lower():
        return "danger"
    return "primary"


def _widget_state(btn: tk.Misc) -> str:
    try:
        st = str(btn.cget("state")).lower()
    except Exception:      # noqa: BLE001
        return "normal"
    return st if st in ("normal", "disabled", "active") else "normal"


def _apply_skin_info(info: dict[str, object]) -> None:
    btn = info["btn"]
    if not isinstance(btn, tk.Button):
        return
    kind = str(info["kind"])
    w = int(str(info["w"]))
    h = int(str(info["h"]))
    state = str(info["state"])
    if _widget_state(btn) == "disabled":
        state = "disabled"
    imgs = info["imgs"]
    if not isinstance(imgs, dict):
        return
    key = (kind, w, h, state)
    img = imgs.get(key)
    if img is None:
        try:
            img = _photo(btn, button_face_png(kind, w, h, state))
        except Exception:      # noqa: BLE001 - fall back to classic look
            return
        imgs[key] = img
        if len(imgs) > 24:
            for old in list(imgs.keys())[:-8]:
                imgs.pop(old, None)
    try:
        if str(btn.cget("image")) != str(img):
            btn.configure(image=img)
    except Exception:          # noqa: BLE001
        return
    try:
        btn.configure(compound="center", padx=0, pady=0, bd=0,
                      highlightthickness=0, width=0, relief="flat")
    except Exception:          # noqa: BLE001
        pass
    try:
        # A disabled face is always the neutral grey render, so the label
        # must be dark ink on it (primary/danger buttons use white fg only
        # while enabled).
        btn.configure(disabledforeground=FG)
    except Exception:          # noqa: BLE001
        pass


def _restore_classic_size(info: dict[str, object]) -> tuple[int, int]:
    btn = info["btn"]
    if not isinstance(btn, tk.Button):
        return 8, 8
    try:
        try:
            orig_width = int(float(str(info.get("width", "0")) or 0))
        except (TypeError, ValueError):
            orig_width = 0
        btn.configure(image="", compound="none",
                      padx=int(float(str(info["padx"]))),
                      pady=int(float(str(info["pady"]))),
                      bd=int(float(str(info["bd"]))),
                      highlightthickness=int(float(str(info["hl"]))),
                      width=orig_width)
        w = int(btn.tk.call("winfo", "reqwidth", str(btn)))
        h = int(btn.tk.call("winfo", "reqheight", str(btn)))
        return max(8, w), max(8, h)
    except Exception:          # noqa: BLE001
        return max(8, int(str(info["w"]))), max(8, int(str(info["h"])))


def set_button_state(btn: tk.Misc, state: str) -> bool:
    """Apply a hover/pressed/normal face to an ordinary skinned button."""
    info = getattr(btn, "_aero_skin", None)
    if not isinstance(info, dict) or state not in ("normal", "hover",
                                                   "pressed"):
        return False
    if _widget_state(btn) == "disabled" and state != "normal":
        return False
    info["state"] = state
    _apply_skin_info(info)
    return True


def skin_button(btn: tk.Button, kind: str | None = None) -> bool:
    """Give a classic tk.Button a glossy Aero face at its exact Tk size."""
    try:
        if getattr(btn, "_aero_skin", None) is not None:
            return True
        try:
            w = int(btn.tk.call("winfo", "reqwidth", str(btn)))
            h = int(btn.tk.call("winfo", "reqheight", str(btn)))
        except Exception:      # noqa: BLE001
            w = int(btn.winfo_reqwidth())
            h = int(btn.winfo_reqheight())
        if w < 8 or h < 8:
            return False
        info: dict[str, object] = {
            "btn": btn,
            "kind": kind or _kind_for_button(btn),
            "padx": int(float(btn.cget("padx") or 0)),
            "pady": int(float(btn.cget("pady") or 0)),
            "bd": int(float(btn.cget("bd") or 0)),
            "hl": int(float(btn.cget("highlightthickness") or 0)),
            "width": str(btn.cget("width")),
            "w": max(8, w),
            "h": max(8, h),
            "imgs": {},
            "state": "normal",
            "text": str(btn.cget("text")),
            "font": btn.cget("font"),
        }
        setattr(btn, "_aero_skin", info)
        _apply_skin_info(info)

        def _on_enter(_e: object, b: tk.Button = btn) -> None:
            set_button_state(b, "hover")

        def _on_leave(_e: object, b: tk.Button = btn) -> None:
            set_button_state(b, "normal")

        def _on_press(_e: object, b: tk.Button = btn) -> None:
            set_button_state(b, "pressed")

        def _on_release(_e: object, b: tk.Button = btn) -> None:
            set_button_state(b, "hover")

        btn.bind("<Enter>", _on_enter, add="+")
        btn.bind("<Leave>", _on_leave, add="+")
        btn.bind("<ButtonPress-1>", _on_press, add="+")
        btn.bind("<ButtonRelease-1>", _on_release, add="+")
        return True
    except Exception:          # noqa: BLE001 - cosmetic only
        return False


def refresh_button(btn: tk.Misc) -> bool:
    """Re-measure a skinned button after its text/state changed."""
    info = getattr(btn, "_aero_skin", None)
    if not isinstance(info, dict) or not isinstance(btn, tk.Button):
        return False
    try:
        text = str(btn.cget("text"))
        font = btn.cget("font")
        if text != str(info["text"]) or str(font) != str(info["font"]):
            # Temporarily restore the classic layout to ask Tk for the exact
            # width/height the plain button would have had with the new label.
            w, h = _restore_classic_size(info)
            info["w"], info["h"] = w, h
            info["text"] = text
            info["font"] = font
            imgs = info["imgs"]
            if isinstance(imgs, dict):
                imgs.clear()
        _apply_skin_info(info)
        return True
    except Exception:          # noqa: BLE001
        return False


def set_header_state(btn: tk.Misc, state: str) -> bool:
    """Apply a hover/pressed/normal face to a skinned header button."""
    info = getattr(btn, "_aero_hdr", None)
    if not isinstance(info, dict) or state not in ("normal", "hover",
                                                   "pressed"):
        return False
    if _widget_state(btn) == "disabled" and state != "normal":
        return False
    info["state"] = state
    _apply_header_info(info)
    return True


def skin_header_button(btn: tk.Button, key: str) -> bool:
    """Wrap one of the two header buttons in a label-sized Aero face."""
    try:
        info = getattr(btn, "_aero_hdr", None)
        if not isinstance(info, dict):
            try:
                linespace = int(btn.tk.call(
                    "font", "metrics", str(btn.cget("font")), "-linespace"))
            except Exception:      # noqa: BLE001
                linespace = 21
            # Compact Aero header height: the label plus 7 px of glass above
            # and below, not the old 51 px padded rectangle.
            h = max(34, linespace + 14)
            info = {"btn": btn, "key": key, "h": h, "imgs": {},
                    "state": "normal"}
            setattr(btn, "_aero_hdr", info)

            def _on_enter(_e: object, b: tk.Button = btn) -> None:
                set_header_state(b, "hover")

            def _on_leave(_e: object, b: tk.Button = btn) -> None:
                set_header_state(b, "normal")

            def _on_press(_e: object, b: tk.Button = btn) -> None:
                set_header_state(b, "pressed")

            def _on_release(_e: object, b: tk.Button = btn) -> None:
                set_header_state(b, "hover")

            btn.bind("<Enter>", _on_enter, add="+")
            btn.bind("<Leave>", _on_leave, add="+")
            btn.bind("<ButtonPress-1>", _on_press, add="+")
            btn.bind("<ButtonRelease-1>", _on_release, add="+")
        _apply_header_info(info)
        return True
    except Exception:          # noqa: BLE001 - cosmetic only
        return False


def _header_text_width(btn: tk.Button, text: str) -> int:
    try:
        return int(btn.tk.call("font", "measure", str(btn.cget("font")),
                               text))
    except Exception:          # noqa: BLE001
        return max(1, len(text)) * 7


def _apply_header_info(info: dict[str, object]) -> None:
    btn = info["btn"]
    if not isinstance(btn, tk.Button):
        return
    key = str(info["key"])
    h = int(str(info["h"]))
    text = str(btn.cget("text"))
    w = max(76, _header_text_width(btn, text) + 2 * _HEADER_PAD_X + 2)
    kind = _header_kind(btn, key)
    state = str(info["state"])
    disabled = _widget_state(btn) == "disabled"
    if disabled and kind != "amber":
        state = "disabled"
    elif disabled:
        # the amber "Starting…" state is a busy indicator, not a greyed-out
        # control: keep the glossy amber face, Tk dims the label only.
        state = "normal"
    elif state not in ("normal", "hover", "pressed"):
        state = "normal"
    try:
        # White ink on the saturated green/red/amber faces; dark ink on the
        # grey disabled face and on pale glass. The amber busy face keeps
        # white text while Tk holds the button disabled.
        light_ink = disabled and kind == "amber"
        btn.configure(disabledforeground="#f6fbff" if light_ink else FG)
    except Exception:          # noqa: BLE001
        pass
    imgs = info["imgs"]
    if not isinstance(imgs, dict):
        return
    cache_key = (kind, w, h, state)
    img = imgs.get(cache_key)
    if img is None:
        try:
            img = _photo(btn, button_face_png(kind, w, h, state))
        except Exception:      # noqa: BLE001
            return
        imgs[cache_key] = img
        if len(imgs) > 48:
            for old in list(imgs.keys())[:-16]:
                imgs.pop(old, None)
    try:
        if str(btn.cget("image")) != str(img):
            btn.configure(image=img)
    except Exception:          # noqa: BLE001
        return
    try:
        btn.configure(compound="center", padx=0, pady=0, bd=0,
                      highlightthickness=0, width=0, relief="flat")
    except Exception:          # noqa: BLE001
        pass


def refresh_header_button(btn: tk.Misc) -> bool:
    info = getattr(btn, "_aero_hdr", None)
    if not isinstance(info, dict) or not isinstance(btn, tk.Button):
        return False
    try:
        _apply_header_info(info)
        return True
    except Exception:          # noqa: BLE001
        return False


def refresh_widget(widget: tk.Misc) -> bool:
    """Refresh whichever Aero skin (header or ordinary) a widget carries."""
    try:
        if isinstance(getattr(widget, "_aero_hdr", None), dict):
            return refresh_header_button(widget)
        if isinstance(getattr(widget, "_aero_skin", None), dict):
            return refresh_button(widget)
    except Exception:          # noqa: BLE001
        pass
    return False


# Small standalone Python export helper used by tests/asset tooling.
def png_size(data: bytes) -> tuple[int, int]:
    """(width, height) of a PNG byte string, or (0, 0) if not a PNG."""
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return 0, 0
    if data[12:16] != b"IHDR":
        return 0, 0
    return struct.unpack(">II", data[16:24])
