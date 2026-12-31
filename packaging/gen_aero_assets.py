"""Generate HookIP's Windows 7 Aero-inspired logo, icon and button assets.

Stdlib-only and deterministic: run from the repository root with

    python packaging/gen_aero_assets.py

It writes:
  assets/hookip_*.png / hookip_*.ico      (window, tray, taskbar, exe icon)
  assets/aero/logo_*.png                  (all sizes, blue + test variants)
  assets/aero/buttons/<kind>_<state>.png  (glossy button face sheet)
  assets/aero/button_states.png           (contact sheet of every face)

The app renders the same button faces at each widget's exact pixel size via
hookip/theme.py; these files are the shipped visual asset set (and the
button sheet / logos are what the docs show).
"""
from __future__ import annotations

import math
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from hookip import theme  # noqa: E402

MASTER = 768
SIZES = (16, 24, 32, 48, 64, 128, 256)


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else hi if v > hi else v


def _mix(a: tuple[float, float, float], b: tuple[float, float, float],
         t: float) -> tuple[float, float, float]:
    t = _clamp(t)
    return (a[0] + (b[0] - a[0]) * t,
            a[1] + (b[1] - a[1]) * t,
            a[2] + (b[2] - a[2]) * t)


def _rgb(hex_value: str) -> tuple[float, float, float]:
    v = hex_value.lstrip("#")
    return (int(v[0:2], 16) / 255.0, int(v[2:4], 16) / 255.0,
            int(v[4:6], 16) / 255.0)


_VARIANTS = {
    "blue": {
        "bottom": _rgb("#073a78"), "mid": _rgb("#1b78d0"),
        "top": _rgb("#63b9f6"), "glow": _rgb("#d8f2ff"),
        "rim": _rgb("#eaf7ff"), "shadow": _rgb("#062c5e"),
    },
    "test": {
        "bottom": _rgb("#7a3502"), "mid": _rgb("#d9740c"),
        "top": _rgb("#ffbe55"), "glow": _rgb("#fff0cf"),
        "rim": _rgb("#fff4de"), "shadow": _rgb("#5e2700"),
    },
}

_BADGE_BOTTOM = _rgb("#0f6b2f")
_BADGE_MID = _rgb("#23994b")
_BADGE_TOP = _rgb("#7fe89b")
_WHITE = (1.0, 1.0, 1.0)


def _circle_cov(dist: float, radius: float, px: float) -> float:
    """Smooth 1-pixel edge coverage for a circle SDF (dist - radius)."""
    d = dist - radius
    return _clamp(0.5 - d / max(px, 1e-6))


def _over(dst: tuple[float, float, float, float],
          src: tuple[float, float, float], sa: float) -> tuple[float, float,
                                                                 float, float]:
    if sa <= 0.0:
        return dst
    sa = _clamp(sa)
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-9:
        return (0.0, 0.0, 0.0, 0.0)
    r = (src[0] * sa + dr * da * (1.0 - sa)) / out_a
    g = (src[1] * sa + dg * da * (1.0 - sa)) / out_a
    b = (src[2] * sa + db * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def _tri_cov(x: float, y: float, ax: float, ay: float, bx: float, by: float,
             cx: float, cy: float) -> bool:
    """Point-in-triangle test (used only at master resolution)."""
    d1 = (x - bx) * (ay - by) - (ax - bx) * (y - by)
    d2 = (x - cx) * (by - cy) - (bx - cx) * (y - cy)
    d3 = (x - ax) * (cy - ay) - (cx - ax) * (y - ay)
    has_neg = d1 < 0 or d2 < 0 or d3 < 0
    has_pos = d1 > 0 or d2 > 0 or d3 > 0
    return not (has_neg and has_pos)


def render_logo_master(variant: str) -> bytearray:
    """Render the Aero orb logo at MASTER resolution (premultiplied RGBA)."""
    pal = _VARIANTS.get(variant, _VARIANTS["blue"])
    m = MASTER
    px = 2.0 / m
    buf = bytearray(m * m * 4)
    orb_r = 0.93
    ring_cx, ring_cy, ring_r, ring_t = -0.12, 0.0, 0.34, 0.074
    badge_cx, badge_cy, badge_r = 0.48, 0.50, 0.185
    gap = 0.72  # radians half-angle of the ring opening on the right

    for iy in range(m):
        ny = (iy + 0.5) * px - 1.0
        for ix in range(m):
            nx = (ix + 0.5) * px - 1.0
            dist = math.hypot(nx, ny)
            dst: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
            # soft outer drop shadow makes the orb readable on white panels
            sh_cov = _clamp(0.5 + (orb_r + 0.045 - dist) / px)
            if sh_cov > 0.0 and dist > orb_r - 0.02:
                sh_a = 0.20 * _clamp((dist - (orb_r - 0.02)) / 0.10) \
                    * _clamp((orb_r + 0.10 - dist) / 0.08)
                if sh_a > 0.0:
                    dst = _over(dst, pal["shadow"], sh_a * sh_cov)
            # orb itself
            orb_cov = _clamp(0.5 + (orb_r - dist) / px)
            if orb_cov > 0.0:
                # vertical/radial glass gradient
                g = _clamp(0.56 - 0.46 * ny + 0.10 * nx)
                if g < 0.5:
                    col = _mix(pal["bottom"], pal["mid"], g / 0.5)
                else:
                    col = _mix(pal["mid"], pal["top"], (g - 0.5) / 0.5)
                # upper-left diffuse glow
                d_hi = math.hypot(nx + 0.34, ny + 0.40)
                hi = _clamp(1.0 - d_hi / 0.86) ** 1.8
                col = _mix(col, pal["glow"], hi * 0.62)
                # lower bounce light
                d_lo = math.hypot(nx - 0.20, ny - 0.58)
                lo = _clamp(1.0 - d_lo / 0.72) ** 2.2
                col = _mix(col, pal["top"], lo * 0.22)
                # outer rim + inner darker bevel
                if dist > orb_r - 0.060:
                    depth = (dist - (orb_r - 0.060)) / 0.060
                    rim_col = _mix(pal["mid"], pal["rim"], 0.55 + 0.35 * _clamp(-ny))
                    col = _mix(col, rim_col, _clamp(depth) * 0.78)
                elif dist > orb_r - 0.115:
                    depth = (dist - (orb_r - 0.115)) / 0.055
                    if ny > -0.15:
                        col = _mix(col, pal["shadow"], depth * 0.22)
                # big top gloss ellipse
                ex = nx / 0.84
                ey = (ny + 0.54) / 0.48
                e = ex * ex + ey * ey
                if e < 1.0 and ny < -0.02:
                    gloss = 0.50 * ((1.0 - e) ** 0.72) \
                        * _clamp((-ny - 0.02) / 0.28)
                    col = _mix(col, _WHITE, gloss)
                # small specular oval
                sx = (nx + 0.30) / 0.27
                sy = (ny + 0.56) / 0.13
                se = sx * sx + sy * sy
                if se < 1.0:
                    col = _mix(col, _WHITE, 0.78 * ((1.0 - se) ** 0.65))
                dst = _over(dst, col, orb_cov)

                # emblem inside the orb: drop shadow first, then ring + arrow
                if dist < orb_r - 0.01:
                    # shadow layer
                    for off in (0.042,):
                        sx2, sy2 = nx, ny - off
                        rdist = math.hypot(sx2 - ring_cx, sy2 - ring_cy)
                        ang = math.atan2(sy2 - ring_cy, sx2 - ring_cx)
                        in_ring = (abs(rdist - ring_r) <= ring_t
                                   and abs(ang) >= gap)
                        in_arrow = _arrow_hit(sx2, sy2)
                        if in_ring or in_arrow:
                            dst = _over(dst, pal["shadow"], 0.34 * orb_cov)
                    # white ring (opening on the right)
                    rdist = math.hypot(nx - ring_cx, ny - ring_cy)
                    ang = math.atan2(ny - ring_cy, nx - ring_cx)
                    in_ring = (abs(rdist - ring_r) <= ring_t
                               and abs(ang) >= gap)
                    ring_aa = 1.0
                    if in_ring:
                        edge = ring_t - abs(rdist - ring_r)
                        ring_aa = _clamp(edge / px + 0.5) * _clamp(
                            (abs(ang) - gap) / 0.035 + 0.5)
                    if ring_aa > 0.0 and in_ring:
                        white_col = _mix(_WHITE, pal["glow"], 0.25
                                         + 0.2 * _clamp(ny))
                        dst = _over(dst, white_col, ring_aa)
                    if _arrow_hit(nx, ny):
                        white_col = _mix(_WHITE, pal["glow"], 0.18
                                         + 0.2 * _clamp(ny + 0.2))
                        dst = _over(dst, white_col, 1.0)
                    # green verified badge (white rim + glossy green + check)
                    bdist = math.hypot(nx - badge_cx, ny - badge_cy)
                    rim_cov = _clamp(0.5 + (badge_r + 0.038 - bdist) / px)
                    if rim_cov > 0.0:
                        dst = _over(dst, _WHITE, rim_cov * 0.96)
                    b_cov = _clamp(0.5 + (badge_r - bdist) / px)
                    if b_cov > 0.0:
                        bg_t = _clamp((ny - (badge_cy - badge_r))
                                      / (2.0 * badge_r))
                        if bg_t < 0.5:
                            bc = _mix(_BADGE_TOP, _BADGE_MID, bg_t / 0.5)
                        else:
                            bc = _mix(_BADGE_MID, _BADGE_BOTTOM,
                                      (bg_t - 0.5) / 0.5)
                        if bg_t < 0.42:
                            bc = _mix(bc, _WHITE, 0.30
                                      * (1.0 - bg_t / 0.42))
                        # white check mark (two capsules)
                        bx = nx - badge_cx
                        by = ny - badge_cy
                        if (_capsule(bx, by, -0.095, 0.010, -0.025, 0.085,
                                     0.036)
                                or _capsule(bx, by, -0.025, 0.085, 0.110,
                                            -0.075, 0.036)):
                            bc = _mix(bc, _WHITE, 0.97)
                        dst = _over(dst, bc, b_cov)

            if dst[3] > 0.0:
                # store premultiplied RGBA for correct box downsampling
                o = (iy * m + ix) * 4
                buf[o] = int(round(_clamp(dst[0]) * dst[3] * 255.0))
                buf[o + 1] = int(round(_clamp(dst[1]) * dst[3] * 255.0))
                buf[o + 2] = int(round(_clamp(dst[2]) * dst[3] * 255.0))
                buf[o + 3] = int(round(_clamp(dst[3]) * 255.0))
    return buf


def _capsule(x: float, y: float, ax: float, ay: float, bx: float, by: float,
             radius: float) -> bool:
    dx, dy = bx - ax, by - ay
    denom = dx * dx + dy * dy
    t = 0.0 if denom <= 1e-12 else _clamp(((x - ax) * dx + (y - ay) * dy)
                                          / denom)
    px_, py_ = ax + dx * t, ay + dy * t
    return math.hypot(x - px_, y - py_) <= radius


def _arrow_hit(x: float, y: float) -> bool:
    # shaft
    if 0.14 <= x <= 0.70 and abs(y) <= 0.065:
        return True
    # arrow head, tip pointing left into the ring opening
    return _tri_cov(x, y, -0.02, 0.0, 0.22, 0.185, 0.22, -0.185)


def _downsample(master: bytearray, target: int) -> bytes:
    """Box-filter the premultiplied master down to target x target RGBA."""
    block = MASTER // target
    rows: list[bytes] = []
    inv = 1.0 / float(block * block)
    for ty in range(target):
        row = bytearray(target * 4)
        y0 = ty * block
        for tx in range(target):
            x0 = tx * block
            sr = sg = sb = sa = 0
            for sy in range(y0, y0 + block):
                base = (sy * MASTER + x0) * 4
                for sx in range(block):
                    o = base + sx * 4
                    sr += master[o]
                    sg += master[o + 1]
                    sb += master[o + 2]
                    sa += master[o + 3]
            ar = sr * inv
            ag = sg * inv
            ab = sb * inv
            aa = sa * inv
            if aa > 0.5:
                out_r = min(255, int(round(ar * 255.0 / aa)))
                out_g = min(255, int(round(ag * 255.0 / aa)))
                out_b = min(255, int(round(ab * 255.0 / aa)))
                out_a = min(255, int(round(aa)))
            else:
                out_r = out_g = out_b = out_a = 0
            o2 = tx * 4
            row[o2] = out_r
            row[o2 + 1] = out_g
            row[o2 + 2] = out_b
            row[o2 + 3] = out_a
        rows.append(bytes(row))
    return theme.png_from_rows(target, target, rows)


def write_ico(path: str, png_by_size: dict[int, bytes]) -> None:
    sizes = sorted(png_by_size)
    header = struct.pack("<HHH", 0, 1, len(sizes))
    entries = bytearray()
    body = bytearray()
    offset = 6 + 16 * len(sizes)
    for s in sizes:
        data = png_by_size[s]
        entries.extend(struct.pack("<BBBBHHII",
                                   0 if s >= 256 else s,
                                   0 if s >= 256 else s,
                                   0, 0, 1, 32, len(data), offset))
        body.extend(data)
        offset += len(data)
    with open(path, "wb") as fh:
        fh.write(header + bytes(entries) + bytes(body))


def _button_rows_raw(kind: str, w: int, h: int, state: str) -> list[bytes]:
    """Reuse button_face_png's palette by decoding its PNG IDAT (own encoder)."""
    import zlib
    png = theme.button_face_png(kind, w, h, state)
    # parse chunks: IHDR at 8..33, IDAT follows
    pos = 8
    idat = bytearray()
    while pos < len(png):
        ln = struct.unpack(">I", png[pos:pos + 4])[0]
        tag = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + ln]
        if tag == b"IDAT":
            idat.extend(data)
        pos += 12 + ln
    raw = zlib.decompress(bytes(idat))
    stride = 1 + w * 4
    return [raw[y * stride + 1:(y + 1) * stride] for y in range(h)]


def make_button_sheet(path: str) -> None:
    kinds = ("primary", "danger", "amber", "glass", "secondary")
    states = ("normal", "hover", "pressed", "disabled")
    w, h, gap = 168, 36, 16
    sheet_w = gap + len(states) * (w + gap)
    sheet_h = gap + len(kinds) * (h + gap)
    rows = [bytearray(bytes((220, 235, 250, 255)) * sheet_w)
            for _ in range(sheet_h)]
    for ki, kind in enumerate(kinds):
        for si, state in enumerate(states):
            pix = _button_rows_raw(kind, w, h, state)
            ox = gap + si * (w + gap)
            oy = gap + ki * (h + gap)
            for y in range(h):
                src = pix[y]
                dst = rows[oy + y]
                for x in range(w):
                    o = x * 4
                    a = src[o + 3]
                    if a == 255:
                        dst[(ox + x) * 4:(ox + x) * 4 + 4] = src[o:o + 4]
                    elif a > 0:
                        da = 255 - a
                        dst[(ox + x) * 4:(ox + x) * 4 + 4] = bytes((
                            (src[o] * a + dst[(ox + x) * 4] * da) // 255,
                            (src[o + 1] * a + dst[(ox + x) * 4 + 1] * da) // 255,
                            (src[o + 2] * a + dst[(ox + x) * 4 + 2] * da) // 255,
                            255))
    with open(path, "wb") as fh:
        fh.write(theme.png_from_rows(sheet_w, sheet_h, [bytes(r) for r in rows]))


def main() -> int:
    assets = os.path.join(ROOT, "assets")
    aero = os.path.join(assets, "aero")
    buttons = os.path.join(aero, "buttons")
    os.makedirs(buttons, exist_ok=True)

    pngs: dict[str, dict[int, bytes]] = {}
    for variant in ("blue", "test"):
        print(f"rendering {variant} logo master {MASTER}x{MASTER}...",
              flush=True)
        master = render_logo_master(variant)
        made: dict[int, bytes] = {}
        for s in SIZES:
            made[s] = _downsample(master, s)
            print(f"  {variant} {s}px: {len(made[s])} bytes", flush=True)
        pngs[variant] = made

    # canonical assets used by the app / exe / tray
    canonical = {
        os.path.join(assets, "hookip_256.png"): pngs["blue"][256],
        os.path.join(assets, "hookip_32.png"): pngs["blue"][32],
        os.path.join(assets, "hookip_test_256.png"): pngs["test"][256],
        os.path.join(assets, "hookip_test_32.png"): pngs["test"][32],
    }
    for path, data in canonical.items():
        with open(path, "wb") as fh:
            fh.write(data)
    write_ico(os.path.join(assets, "hookip.ico"), pngs["blue"])
    write_ico(os.path.join(assets, "hookip_test.ico"), pngs["test"])

    # full generated logo set under assets/aero
    for variant in ("blue", "test"):
        for s in SIZES:
            with open(os.path.join(aero, f"logo_{variant}_{s}.png"), "wb") as fh:
                fh.write(pngs[variant][s])

    # button faces exported from the same renderer the app uses at runtime
    for kind in ("primary", "danger", "amber", "glass", "secondary"):
        for state in ("normal", "hover", "pressed", "disabled"):
            data = theme.button_face_png(kind, 168, 36, state)
            with open(os.path.join(buttons, f"{kind}_{state}.png"),
                      "wb") as fh:
                fh.write(data)
    make_button_sheet(os.path.join(aero, "button_states.png"))
    print("done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
