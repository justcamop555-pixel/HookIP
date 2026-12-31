"""Aero theme regression suite: palette, contrast, artwork and Tk skinning.

Pins the Windows 7 Aero-inspired redesign:
  * the shared palette in hookip/theme.py keeps >= 4.5:1 contrast on every
    surface it is used on, and the old dark literals are gone from the app;
  * the generated artwork (published blue + local-test orange orb logos,
    multi-size ICOs and the 20-face button sheet) exists, has the right
    pixel sizes, and matches the runtime renderer byte for byte;
  * skinning a real Tk button keeps its requested footprint, follows text
    changes, exposes hover/pressed states and gives the header buttons the
    compact label-sized faces without breaking white-on-saturated contrast.
"""
import os
import struct
import sys
import tkinter as tk

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
getattr(sys.stdout, "reconfigure", lambda **k: None)(
    encoding="utf-8", errors="replace")

from hookip import theme  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "assets")
AERO = os.path.join(ASSETS, "aero")

_pass = 0
_fail = 0


def check(name, ok, detail=""):
    global _pass, _fail
    if ok:
        _pass += 1
        print(f"PASS {name}")
    else:
        _fail += 1
        print(f"FAIL {name}  {detail}")


def _lum(c):
    c = c.lstrip("#")
    r, g, b = (int(c[i:i + 2], 16) / 255 for i in (0, 2, 4))

    def lin(x):
        return (x / 12.92) if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _cr(a, b):
    x, y = sorted((_lum(a), _lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def _read_ico(path):
    data = open(path, "rb").read()
    if len(data) < 6:
        return None
    reserved, kind, count = struct.unpack("<HHH", data[:6])
    entries = []
    for i in range(count):
        off = 6 + 16 * i
        w, h, cc, res, planes, bpp, size, offset = struct.unpack(
            "<BBBBHHII", data[off:off + 16])
        entries.append({"w": 256 if w == 0 else w,
                        "h": 256 if h == 0 else h, "bpp": bpp,
                        "size": size, "offset": offset,
                        "data": data[offset:offset + size]})
    return {"reserved": reserved, "kind": kind, "count": count,
            "entries": entries, "length": len(data)}


# ---------------------------------------------------------------------------
# Palette + contrast
# ---------------------------------------------------------------------------
TOKENS = ("BG", "HEADER_BG", "PANEL", "PANEL_ALT", "PANEL_ALT_HOVER",
          "HEADER_CHIP_BG", "FIELD_BG", "LOG_BG", "BORDER", "BORDER_SOFT",
          "FIELD_BORDER", "TAB_BG", "TAB_SEL_BG", "ACCENT", "FG", "MUTED",
          "OK", "WARN", "ERR", "INFO", "TEAL", "DIM", "TS", "OK_SOFT",
          "WARN_HI", "HIT_BG", "HIT_FG", "SELECT_BG", "SELECT_FG", "BTN_OK",
          "BTN_OK_HI", "BTN_ERR", "BTN_ERR_HI", "CARD_BG", "CARD_START",
          "CARD_FG", "CARD_MUTED", "CARD_OK", "CARD_WARN", "CARD_ERR",
          "SPARK_BASE", "SPARK_MID", "SCROLL_THUMB", "SCROLL_TROUGH",
          "SCROLL_HOVER", "SCROLL_ARROW", "TOOLTIP_BG", "TOOLTIP_FG",
          "TOOLTIP_BORDER")
_bad_hex = []
for _t in TOKENS:
    _v = getattr(theme, _t, None)
    if not (isinstance(_v, str) and len(_v) == 7 and _v.startswith("#")
            and all(c in "0123456789abcdef" for c in _v[1:].lower())):
        _bad_hex.append(f"{_t}={_v!r}")
check("palette: every theme token is a #rrggbb colour", not _bad_hex,
      str(_bad_hex))

for _name, _fg, _bg, _need in (
        ("FG on PANEL", theme.FG, theme.PANEL, 4.5),
        ("FG on BG", theme.FG, theme.BG, 4.5),
        ("FG on HEADER_BG", theme.FG, theme.HEADER_BG, 4.5),
        ("FG on PANEL_ALT", theme.FG, theme.PANEL_ALT, 4.5),
        ("MUTED on PANEL", theme.MUTED, theme.PANEL, 4.5),
        ("MUTED on BG", theme.MUTED, theme.BG, 4.5),
        ("MUTED on HEADER_BG", theme.MUTED, theme.HEADER_BG, 4.5),
        ("MUTED on HEADER_CHIP_BG", theme.MUTED, theme.HEADER_CHIP_BG, 4.5),
        ("ACCENT on PANEL", theme.ACCENT, theme.PANEL, 4.5),
        ("ACCENT on BG", theme.ACCENT, theme.BG, 4.5),
        ("OK on PANEL", theme.OK, theme.PANEL, 4.5),
        ("OK on BG", theme.OK, theme.BG, 4.5),
        ("WARN on PANEL", theme.WARN, theme.PANEL, 4.5),
        ("WARN on BG", theme.WARN, theme.BG, 4.5),
        ("ERR on PANEL", theme.ERR, theme.PANEL, 4.5),
        ("ERR on BG", theme.ERR, theme.BG, 4.5),
        ("INFO on LOG_BG", theme.INFO, theme.LOG_BG, 4.5),
        ("TEAL on LOG_BG", theme.TEAL, theme.LOG_BG, 4.5),
        ("DIM on LOG_BG", theme.DIM, theme.LOG_BG, 4.5),
        ("TS on LOG_BG", theme.TS, theme.LOG_BG, 4.5),
        ("SELECT_FG on SELECT_BG", theme.SELECT_FG, theme.SELECT_BG, 4.5),
        ("HIT_FG on HIT_BG", theme.HIT_FG, theme.HIT_BG, 4.5),
        ("TOOLTIP_FG on TOOLTIP_BG", theme.TOOLTIP_FG, theme.TOOLTIP_BG, 4.5),
        ("white on BTN_OK", "#ffffff", theme.BTN_OK, 4.5),
        ("white on BTN_OK_HI", "#ffffff", theme.BTN_OK_HI, 4.5),
        ("white on BTN_ERR", "#ffffff", theme.BTN_ERR, 4.5),
        ("white on BTN_ERR_HI", "#ffffff", theme.BTN_ERR_HI, 4.5),
        ("CARD_FG on CARD_BG", theme.CARD_FG, theme.CARD_BG, 4.5),
        ("CARD_MUTED on CARD_BG", theme.CARD_MUTED, theme.CARD_BG, 4.5),
        ("CARD_OK on CARD_BG", theme.CARD_OK, theme.CARD_BG, 4.5),
        ("CARD_WARN on CARD_BG", theme.CARD_WARN, theme.CARD_BG, 4.5),
        ("CARD_ERR on CARD_BG", theme.CARD_ERR, theme.CARD_BG, 4.5),
        ("CARD_FG on CARD_START", theme.CARD_FG, theme.CARD_START, 4.5)):
    _r = _cr(_fg, _bg)
    check(f"contrast: {_name} >= {_need}:1", _r >= _need, f"{_r:.2f}")

# ---------------------------------------------------------------------------
# Generated artwork
# ---------------------------------------------------------------------------
_logo_sizes = (16, 24, 32, 48, 64, 128, 256)
for _variant in ("blue", "test"):
    _miss = []
    for _s in _logo_sizes:
        _p = os.path.join(AERO, f"logo_{_variant}_{_s}.png")
        if not os.path.isfile(_p):
            _miss.append(os.path.basename(_p))
            continue
        _data = open(_p, "rb").read()
        if theme.png_size(_data) != (_s, _s):
            _miss.append(f"{os.path.basename(_p)}={theme.png_size(_data)}")
    check(f"assets: {_variant} logo masters exist at all 7 sizes", not _miss,
          str(_miss))

    _icon = os.path.join(ASSETS,
                         "hookip_test.ico" if _variant == "test"
                         else "hookip.ico")
    _iread = _read_ico(_icon)
    _ok_ico = bool(_iread)
    _detail = ""
    if _iread:
        _sizes = [e["w"] for e in _iread["entries"]]
        _ok_ico = (_iread["reserved"] == 0 and _iread["kind"] == 1
                   and _iread["count"] == len(_logo_sizes)
                   and _sizes == list(_logo_sizes)
                   and all(e["w"] == e["h"] and e["bpp"] == 32
                           and e["data"][:8] == b"\x89PNG\r\n\x1a\n"
                           and theme.png_size(e["data"]) == (e["w"], e["w"])
                           for e in _iread["entries"]))
        _detail = f"count={_iread['count']} sizes={_sizes}"
    check(f"assets: {_variant} .ico carries 7 PNG entries 16..256",
          _ok_ico, _detail)

    # ICO entries must be byte-identical to the same-size logo masters.
    if _iread:
        _mismatch = []
        for _e in _iread["entries"]:
            _p = os.path.join(AERO, f"logo_{_variant}_{_e['w']}.png")
            if not os.path.isfile(_p) or open(_p, "rb").read() != _e["data"]:
                _mismatch.append(_e["w"])
        check(f"assets: {_variant} icon entries match the logo masters",
              not _mismatch, str(_mismatch))

    _p256 = os.path.join(ASSETS,
                         "hookip_test_256.png" if _variant == "test"
                         else "hookip_256.png")
    _p32 = os.path.join(ASSETS,
                        "hookip_test_32.png" if _variant == "test"
                        else "hookip_32.png")
    check(f"assets: {_variant} root PNGs are 256 px and 32 px Aero logos",
          os.path.isfile(_p256) and os.path.isfile(_p32)
          and theme.png_size(open(_p256, "rb").read()) == (256, 256)
          and theme.png_size(open(_p32, "rb").read()) == (32, 32)
          and open(_p256, "rb").read() == open(
              os.path.join(AERO, f"logo_{_variant}_256.png"), "rb").read()
          and open(_p32, "rb").read() == open(
              os.path.join(AERO, f"logo_{_variant}_32.png"), "rb").read(), "")

check("assets: blue and test logos are visibly different palettes",
      open(os.path.join(AERO, "logo_blue_256.png"), "rb").read()
      != open(os.path.join(AERO, "logo_test_256.png"), "rb").read(), "")

# Button face files + runtime renderer
_bad_faces = []
for _kind in ("primary", "danger", "amber", "glass", "secondary"):
    for _state in ("normal", "hover", "pressed", "disabled"):
        _p = os.path.join(AERO, "buttons", f"{_kind}_{_state}.png")
        if not os.path.isfile(_p):
            _bad_faces.append(f"{_kind}_{_state}:missing")
            continue
        _data = open(_p, "rb").read()
        if theme.png_size(_data) != (168, 36):
            _bad_faces.append(f"{_kind}_{_state}:{theme.png_size(_data)}")
        _live = theme.button_face_png(_kind, 168, 36, _state)
        if _live != _data:
            _bad_faces.append(f"{_kind}_{_state}:renderer-mismatch")
check("assets: 20 button faces exist, are 168x36 and match the renderer",
      not _bad_faces, str(_bad_faces[:4]))

_sheet = os.path.join(AERO, "button_states.png")
check("assets: button contact sheet is 752x276",
      os.path.isfile(_sheet)
      and theme.png_size(open(_sheet, "rb").read()) == (752, 276), "")

check("theme: png_size rejects non-PNG bytes",
      theme.png_size(b"") == (0, 0) and theme.png_size(b"not a png") == (0, 0)
      and theme.png_size(b"\x89PNG\r\n\x1a\n" + b"\x00" * 30) == (0, 0), "")

_bad_render = []
for _kind in ("primary", "danger", "amber", "glass", "secondary", "bogus"):
    for _state in ("normal", "hover", "pressed", "disabled", "bogus"):
        _png = theme.button_face_png(_kind, 48, 22, _state)
        if theme.png_size(_png) != (48, 22):
            _bad_render.append(f"{_kind}/{_state}:{theme.png_size(_png)}")
        if _png[:8] != b"\x89PNG\r\n\x1a\n":
            _bad_render.append(f"{_kind}/{_state}:signature")
check("theme: every button kind/state renders a valid requested-size PNG",
      not _bad_render, str(_bad_render[:4]))

check("theme: renderer clamps tiny requests to 8x8 and is deterministic",
      theme.png_size(theme.button_face_png("glass", 1, 1)) == (8, 8)
      and theme.button_face_png("glass", 64, 24)
      == theme.button_face_png("glass", 64, 24), "")

_distinct = all(
    len({theme.button_face_png(k, 64, 24, s)
         for s in ("normal", "hover", "pressed", "disabled")}) == 4
    for k in ("primary", "danger", "amber", "glass", "secondary"))
check("theme: normal/hover/pressed/disabled faces are all distinct",
      _distinct, "")


def _png_rows(data):
    """Decode theme.png_from_rows' filter-0 RGBA output into raw rows."""
    import zlib
    pos = 8
    idat = bytearray()
    w, h = theme.png_size(data)
    while pos < len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        tag = data[pos + 4:pos + 8]
        if tag == b"IDAT":
            idat.extend(data[pos + 8:pos + 8 + ln])
        pos += 12 + ln
    raw = zlib.decompress(bytes(idat))
    stride = 1 + w * 4
    return [raw[y * stride + 1:(y + 1) * stride] for y in range(h)]


_transparent_faces = []
for _kind in ("primary", "danger", "amber", "glass", "secondary"):
    for _state in ("normal", "hover", "pressed", "disabled"):
        for _w, _h in ((168, 36), (48, 22), (8, 8)):
            _rows = _png_rows(theme.button_face_png(_kind, _w, _h, _state))
            for _row in _rows:
                if any(_row[_i + 3] != 255 for _i in range(0, len(_row), 4)):
                    _transparent_faces.append(f"{_kind}/{_state}/{_w}x{_h}")
                    break
check("theme: button faces are fully opaque square rectangles with no "
      "transparent corners (no second layer under the image)",
      not _transparent_faces, str(_transparent_faces[:4]))

_worst_btn_cr = 99.0
_worst_btn_where = ""
for _kind in ("primary", "danger", "amber"):
    for _state in ("normal", "hover"):
        _rows = _png_rows(theme.button_face_png(_kind, 168, 36, _state))
        for _y in range(8, 29):
            _row = _rows[_y]
            for _x in range(20, 148):
                _o = _x * 4
                _c = _row[_o:_o + 3]
                _lum_bg = _lum("#%02x%02x%02x" % (_c[0], _c[1], _c[2]))
                _r = 1.05 / (_lum_bg + 0.05)
                if _r < _worst_btn_cr:
                    _worst_btn_cr = _r
                    _worst_btn_where = f"{_kind}/{_state}@{_x},{_y}"
check("theme: white header-button labels stay >= 4.5:1 across the text "
      "band on saturated faces",
      _worst_btn_cr >= 4.5, f"{_worst_btn_cr:.2f} at {_worst_btn_where}")

# ---------------------------------------------------------------------------
# Source hygiene: the dark literals are gone and every surface uses tokens
# ---------------------------------------------------------------------------
_old_literals = ("#202634", "#0d1017", "#2a3244", "#11151d", "#1b2130",
                 "#141a27", "#1f2633", "#171d28", "#12161f", "#161a21")
_offenders = []
for _fn in os.listdir(os.path.join(ROOT, "hookip")):
    if not _fn.endswith(".py"):
        continue
    _txt = open(os.path.join(ROOT, "hookip", _fn), encoding="utf-8").read()
    _low = _txt.lower()
    for _lit in _old_literals:
        if _lit in _low:
            _offenders.append(f"{_fn}:{_lit}")
check("theme: old dark-theme hex literals are gone from hookip/*.py",
      not _offenders, str(_offenders))

_app_src = open(os.path.join(ROOT, "hookip", "app.py"),
                encoding="utf-8").read()
check("theme: app.py imports the shared theme module and palette tokens",
      "from . import theme as _aero" in _app_src
      and "BG = _aero.BG" in _app_src
      and "CARD_BG = _aero.CARD_BG" in _app_src
      and "TOOLTIP_BG" in open(os.path.join(ROOT, "hookip", "tooltips.py"),
                               encoding="utf-8").read()
      and "_aero.skin_header_button(self.start_btn" in _app_src
      and "_aero.skin_header_button(self.restore_btn" in _app_src, "")

check("theme: regular buttons are skinned across every tab",
      _app_src.count("_aero.skin_button(") >= 14,
      str(_app_src.count("_aero.skin_button(")))

check("theme: header has no inset square band behind the logo",
      "head = tk.Frame(self.root, bg=BG)" in _app_src
      and "self.head_actions = tk.Frame(head, bg=BG)" in _app_src
      and "image=self._brand_img, bg=BG" in _app_src
      and "bg=HEADER_BG" not in _app_src, "")

_diagui_src = open(os.path.join(ROOT, "hookip", "diagui.py"),
                   encoding="utf-8").read()
check("theme: consent/preview dialogs use the light Aero tokens",
      "_aero.PANEL" in _diagui_src and "_aero.FG" in _diagui_src
      and "_aero.LOG_BG" in _diagui_src
      and "_aero.skin_button(yes_btn" in _diagui_src, "")

_theme_src = open(os.path.join(ROOT, "hookip", "theme.py"),
                  encoding="utf-8").read()
check("theme: shipped theme.py has no assert statements",
      "assert " not in _theme_src, "")

_gen_path = os.path.join(ROOT, "packaging", "gen_aero_assets.py")
_gen_src = open(_gen_path, encoding="utf-8").read()
try:
    compile(_gen_src, _gen_path, "exec")
    _gen_ok = True
except SyntaxError as _exc:
    _gen_ok = False
    print("compile error:", _exc)
check("theme: asset generator compiles and has no stub helper",
      _gen_ok and "NotImplementedError" not in _gen_src
      and "def make_button_sheet" in _gen_src, "")

_faq_src = open(os.path.join(ROOT, "docs", "FAQ.txt"),
                encoding="utf-8").read()
check("docs: FAQ throughput graph matches the blue-sent / green-received key",
      "upload (blue) and download (green)" in _faq_src, "")

# ---------------------------------------------------------------------------
# Live Tk skinning
# ---------------------------------------------------------------------------
try:
    _root = tk.Tk()
    _root.withdraw()
    _tk_ok = True
except Exception as _exc:      # noqa: BLE001
    _root = None
    _tk_ok = False
    print("Tk unavailable:", _exc)

if _tk_ok and _root is not None:
    try:
        _bad_tk = []
        for _t in TOKENS:
            try:
                _root.winfo_rgb(getattr(theme, _t))
            except tk.TclError:
                _bad_tk.append(_t)
        check("tk: every theme token is a Tk-valid colour", not _bad_tk,
              str(_bad_tk))

        # ordinary skinned button keeps its requested footprint exactly
        _b = tk.Button(_root, text="Copy summary", font=("Segoe UI", 9),
                       bg=theme.PANEL_ALT, fg=theme.FG, padx=8, pady=3, bd=1)
        _cw, _ch = _b.winfo_reqwidth(), _b.winfo_reqheight()
        _skinned = theme.skin_button(_b)
        check("tk: skinned button keeps its classic requested size",
              _skinned and _b.winfo_reqwidth() == _cw
              and _b.winfo_reqheight() == _ch,
              f"classic={_cw}x{_ch} now={_b.winfo_reqwidth()}x"
              f"{_b.winfo_reqheight()}")
        _info = getattr(_b, "_aero_skin", None)
        check("tk: skinned button uses centered image-only styling",
              isinstance(_info, dict)
              and str(_b.cget("compound")) == "center"
              and int(float(_b.cget("padx"))) == 0
              and int(float(_b.cget("pady"))) == 0
              and int(float(_b.cget("bd"))) == 0
              and str(_b.cget("width")) == "0"
              and bool(str(_b.cget("image"))), "")

        _old_img = str(_b.cget("image"))
        _hover_ok = theme.set_button_state(_b, "hover")
        _hover_img = str(_b.cget("image"))
        _press_ok = theme.set_button_state(_b, "pressed")
        _press_img = str(_b.cget("image"))
        _normal_ok = theme.set_button_state(_b, "normal")
        check("tk: hover and press swap the face image and leave restores it",
              _hover_ok and _press_ok and _normal_ok
              and _hover_img != _old_img and _press_img != _hover_img
              and str(_b.cget("image")) == _old_img,
              f"old={_old_img} hover={_hover_img} press={_press_img}")

        _info_d = _info if isinstance(_info, dict) else {}
        _b.configure(text="Copy summary and every answer")
        theme.refresh_widget(_b)
        _new_w = _b.winfo_reqwidth()
        check("tk: a text change re-measures the skinned face",
              _new_w > _cw and int(str(_info_d.get("w"))) == _new_w
              and int(str(_info_d.get("h"))) == _ch,
              f"old={_cw} new={_new_w} info={_info_d.get('w')}")

        # width=explicit chars survives a refresh as a layout contract
        _fixed = tk.Button(_root, text="OK", width=12, font=("Segoe UI", 9),
                           bg=theme.PANEL_ALT, fg=theme.FG, padx=6, pady=2)
        _fw = _fixed.winfo_reqwidth()
        theme.skin_button(_fixed)
        _fixed.configure(text="Done")
        theme.refresh_widget(_fixed)
        check("tk: explicit character width is preserved by refresh",
              _fixed.winfo_reqwidth() == _fw,
              f"fixed={_fw} now={_fixed.winfo_reqwidth()}")

        _b.configure(state="disabled")
        theme.refresh_widget(_b)
        _imgs_d = _info_d.get("imgs")
        _imgs_list = list(_imgs_d.keys()) if isinstance(_imgs_d, dict) else []
        check("tk: disabling a skinned button selects the neutral grey face",
              any(k[3] == "disabled" for k in _imgs_list)
              and str(_b.cget("disabledforeground")).lower()
              == theme.FG.lower(), "")

        # header button: compact label-sized face, amber busy face keeps
        # white disabled text, normal Stop switches to the red danger face.
        _hb = tk.Button(_root, text="\u25b6  Start",
                        font=("Segoe UI Semibold", 12), bg=theme.BTN_OK,
                        fg="white", padx=10, pady=8, width=21)
        check("tk: strip header button starts as the old 51 px rectangle",
              _hb.winfo_reqheight() >= 47,
              str(_hb.winfo_reqheight()))
        _hok = theme.skin_header_button(_hb, "start")
        _expect_h = max(34, int(float(_root.tk.call(
            "font", "metrics", str(_hb.cget("font")), "-linespace"))) + 14)
        check("tk: header button gets the compact Aero height",
              _hok and _hb.winfo_reqheight() == _expect_h
              and _expect_h <= 40,
              f"h={_hb.winfo_reqheight()} want={_expect_h}")
        _text_w = int(_root.tk.call("font", "measure",
                                    str(_hb.cget("font")), "\u25b6  Start"))
        _start_w = _hb.winfo_reqwidth()
        check("tk: header face is label width + Aero side padding",
              _start_w == max(76, _text_w + 2 * theme._HEADER_PAD_X + 2),
              f"w={_start_w} text={_text_w}")

        _hb.configure(text="\u21bb  Restore internet")
        theme.refresh_header_button(_hb)
        _restore_w = _hb.winfo_reqwidth()
        check("tk: header label change resizes the face",
              _restore_w > _start_w + 40, f"{_start_w} -> {_restore_w}")

        _hb.configure(state="disabled", bg=theme.WARN,
                      text="\u23f3  Starting\u2026")
        theme.refresh_header_button(_hb)
        _hinfo = getattr(_hb, "_aero_hdr", None)
        _hinfo_d = _hinfo if isinstance(_hinfo, dict) else {}
        _himgs = _hinfo_d.get("imgs")
        _hkeys = list(_himgs.keys()) if isinstance(_himgs, dict) else []
        _amber_face = any(k[0] == "amber" and k[3] == "normal"
                          for k in _hkeys)
        check("tk: Starting busy state keeps the glossy amber face and "
              "white disabled text",
              _amber_face
              and str(_hb.cget("disabledforeground")).lower() == "#f6fbff",
              str(_hb.cget("disabledforeground")))

        _hb.configure(state="normal", bg=theme.BTN_ERR,
                      text="\u25a0  Stop")
        theme.refresh_header_button(_hb)
        _hkeys2 = list(_himgs.keys()) if isinstance(_himgs, dict) else []
        _red_face = any(k[0] == "danger" and k[3] == "normal"
                        for k in _hkeys2)
        check("tk: running Stop uses the red danger face with dark disabled "
              "ink guard",
              _red_face
              and str(_hb.cget("disabledforeground")).lower()
              == theme.FG.lower(), str(_hb.cget("disabledforeground")))

        _rb = tk.Button(_root, text="\u21bb  Restore internet",
                        font=("Segoe UI Semibold", 12), bg=theme.PANEL_ALT,
                        fg=theme.FG, padx=10, pady=8, width=23)
        theme.skin_header_button(_rb, "restore")
        _rb.configure(state="disabled")
        theme.refresh_header_button(_rb)
        _rinfo = getattr(_rb, "_aero_hdr", None)
        check("tk: disabled Restore uses the grey disabled face and dark ink",
              isinstance(_rinfo, dict)
              and any(k[0] == "glass" and k[3] == "disabled"
                      for k in _rinfo["imgs"])
              and str(_rb.cget("disabledforeground")).lower()
              == theme.FG.lower(), "")

        # refresh_widget dispatches to both skin flavours
        _hb.configure(state="normal", bg=theme.BTN_OK, text="\u25b6  Start")
        check("tk: refresh_widget dispatches header and ordinary skins",
              theme.refresh_widget(_hb) and theme.refresh_widget(_b)
              and not theme.refresh_widget(_root), "")
    finally:
        try:
            _root.destroy()
        except tk.TclError:
            pass

# ---------------------------------------------------------------------------
# Face cache is populated on demand
# ---------------------------------------------------------------------------
theme._FACE_CACHE.pop(("glass", 64, 24, "normal"), None)
_regen = theme.button_face_png("glass", 64, 24, "normal")
check("theme: face cache is populated on demand and reused",
      _regen == theme.button_face_png("glass", 64, 24, "normal")
      and ("glass", 64, 24, "normal") in theme._FACE_CACHE, "")

print(f"\nSummary: {_pass}/{_pass + _fail} passed")
sys.exit(1 if _fail else 0)
