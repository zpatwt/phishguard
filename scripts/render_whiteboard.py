#!/usr/bin/env python3
"""GenOffice .whiteboard -> SVG (CLI renderer, no GUI needed).

Usage:  python3 render_whiteboard.py <in.whiteboard> <out.svg>
        rsvg-convert -w 2470 -o out.png out.svg

Style conventions mirror GenOffice's own SVG export: rounded panels (r=min(16,h/4)),
stroke #334155, ink #253247, Noto Sans text, dashed frame 6 4, 5 icon templates.
"""
import json, sys, html

INK = "#253247"
STROKE = "#334155"
ICON_FILL = "#dbeafe"
FONT = "Noto Sans, system-ui, sans-serif"


def esc(s):
    return html.escape(s, quote=True)


def f(n):
    return f"{n:.2f}".rstrip("0").rstrip(".") if isinstance(n, float) else str(n)


def rounded_path(w, h):
    r = min(16.0, h / 4.0)
    return (f"M{f(r)} 0H{f(w - r)}A{f(r)} {f(r)} 0 0 1 {f(w)} {f(r)}"
            f"V{f(h - r)}A{f(r)} {f(r)} 0 0 1 {f(w - r)} {f(h)}"
            f"H{f(r)}A{f(r)} {f(r)} 0 0 1 0 {f(h - r)}"
            f"V{f(r)}A{f(r)} {f(r)} 0 0 1 {f(r)} 0Z")


# --- icon templates copied from GenOffice's export (same sizes in all our boards) ---
ICON_USER = ('<g transform="translate(5 0) scale(1.7916666666666667)" stroke="#334155" stroke-width="0.8930232558139535" '
             'stroke-linecap="round" stroke-linejoin="round"><path d="M24 6a8 8 0 1 0 0 16 8 8 0 0 0 0-16z'
             'M8 42c0-9 7-15 16-15s16 6 16 15z" fill="#dbeafe" fill-rule="evenodd"/></g>')
ICON_GEAR = ('<g transform="translate(5 0) scale(1.7916666666666667)" stroke="#334155" stroke-width="0.8930232558139535" '
             'stroke-linecap="round" stroke-linejoin="round"><path d="M37.58 20.61L43.31 21.29L43.31 26.71L37.58 27.39'
             'L36 31.21L39.57 35.74L35.74 39.57L31.21 36L27.39 37.58L26.71 43.31L21.29 43.31L20.61 37.58L16.79 36'
             'L12.26 39.57L8.43 35.74L12 31.21L10.42 27.39L4.69 26.71L4.69 21.29L10.42 20.61L12 16.79L8.43 12.26'
             'L12.26 8.43L16.79 12L20.61 10.42L21.29 4.69L26.71 4.69L27.39 10.42L31.21 12L35.74 8.43L39.57 12.26'
             'L36 16.79ZM24 17.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13z" fill="#dbeafe" fill-rule="evenodd"/></g>')
ICON_CLOUD = ('<g transform="translate(37.01953125 0) scale(1.7425130208333333)" stroke="#334155" stroke-width="0.9182140855594995" '
              'stroke-linecap="round" stroke-linejoin="round"><path d="M14 38a9 9 0 0 1-1.5-17.9A12 12 0 0 1 35.6 17 '
              '10.6 10.6 0 0 1 35 38z" fill="#dbeafe" fill-rule="evenodd"/></g>')
ICON_DESKTOP = ('<g transform="translate(46.044921875 0) scale(1.8429361979166667)" stroke="#334155" stroke-width="0.8681798110041509" '
                'stroke-linecap="round" stroke-linejoin="round"><path d="M6 8h36v24H6z" fill="#dbeafe" fill-rule="evenodd"/>'
                '<path d="M24 32v8M15 40h18" fill="none"/></g>')
ICON_LOCK = ('<g transform="translate(5 0) scale(1.7916666666666667)" stroke="#334155" stroke-width="0.8930232558139535" '
             'stroke-linecap="round" stroke-linejoin="round"><path d="M10 21h28v21H10z" fill="#dbeafe" fill-rule="evenodd"/>'
             '<path d="M16 21v-6a8 8 0 0 1 16 0v6M24 29v5" fill="none"/></g>')

ICONS = {"user": (ICON_USER, 90, 14), "gear": (ICON_GEAR, 90, 14),
         "cloud": (ICON_CLOUD, 87.640625, 14), "desktop": (ICON_DESKTOP, 92.4609375, 14),
         "lock": (ICON_LOCK, 90, 14)}


def cw(ch, fs):
    o = ord(ch)
    if o >= 0x2E80 or ch in "（）【】，。、；：":
        return fs
    if ch == " " or ch in "il.,:;|·/":
        return fs * 0.30
    if ch.isupper():
        return fs * 0.64
    return fs * 0.545


def _tokens(line):
    """CJK chars are their own token; runs of latin/digits group into a word."""
    toks, buf = [], ""
    for ch in line:
        if ch == " ":
            if buf:
                toks.append(buf); buf = ""
            toks.append(" ")
        elif ord(ch) >= 0x2E80:
            if buf:
                toks.append(buf); buf = ""
            toks.append(ch)
        else:
            buf += ch
    if buf:
        toks.append(buf)
    return toks


def wrap_line(line, fs, maxw):
    if sum(cw(c, fs) for c in line) <= maxw * 1.03:
        return [line]
    out, cur, curw = [], "", 0.0
    for tk in _tokens(line):
        w = sum(cw(c, fs) for c in tk)
        if curw + w > maxw and cur.strip():
            out.append(cur.rstrip())
            cur, curw = "", 0.0
            if tk == " ":
                continue
        cur += tk
        curw += w
    if cur.strip():
        out.append(cur.rstrip())
    return out or [line]


def text_block(w, h, txt, fs, bold=False):
    """centered text block, auto-wrapping to (w-24) like GenOffice; blank lines keep vertical layout"""
    lines = []
    for ln in txt.split("\n"):
        lines += wrap_line(ln, fs, w - 24)
    lh = fs * 1.35
    block = (len(lines) - 1) * lh + fs
    top = (h - block) / 2.0
    out = []
    for i, ln in enumerate(lines):
        if not ln.strip():
            continue
        wt = ' font-weight="600"' if bold else ''
        y = top + fs * 0.85 + i * lh
        out.append(f'<text x="{f(w / 2)}" y="{f(y)}" text-anchor="middle" font-family="{FONT}" '
                   f'font-size="{f(fs)}" fill="{INK}"{wt}>{esc(ln)}</text>')
    return out


def render(src, out):
    d = json.load(open(src, encoding="utf-8"))
    shapes = d.get("shapes", [])

    xs, ys = [], []
    for s in shapes:
        if s.get("type") == "arrow":
            continue
        xs += [s.get("x", 0), s.get("x", 0) + s.get("width", 0)]
        ys += [s.get("y", 0), s.get("y", 0) + s.get("height", 0)]
    pad = 32
    x0, y0, x1, y1 = min(xs) - pad, min(ys) - pad, max(xs) + pad, max(ys) + pad
    W, H = x1 - x0, y1 - y0

    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{f(x0)} {f(y0)} {f(W)} {f(H)}" width="{f(W)}" height="{f(H)}">',
         f'<rect x="{f(x0)}" y="{f(y0)}" width="{f(W)}" height="{f(H)}" fill="white"/>']

    for s in shapes:
        t = s.get("type")
        sh = s.get("shape")
        x, y, w, h = s.get("x", 0), s.get("y", 0), s.get("width", 0), s.get("height", 0)
        fill = s.get("color", "#ffffff")

        if t == "arrow":
            pts = s.get("points", [])
            xy = [(x + p["x"], y + p["y"]) for p in pts]
            o.append(f'<g transform="translate({f(x)} {f(y)})">')
            ps = " ".join(f"{f(p['x'])},{f(p['y'])}" for p in pts)
            o.append(f'<polyline points="{ps}" fill="none" stroke="{INK}" stroke-width="1" stroke-linecap="round" stroke-linejoin="round"/>')
            (ax, ay), (bx, by) = xy[0], xy[-1]
            dx, dy = bx - ax, by - ay
            L = (dx * dx + dy * dy) ** 0.5 or 1
            ux, uy = dx / L, dy / L
            # arrow head (same proportions as GenOffice export)
            hl, hw = 6.07, 3.48
            p1 = (bx - ux * hl + (-uy) * hw, by - uy * hl + ux * hw)
            p2 = (bx - ux * hl - (-uy) * hw, by - uy * hl - ux * hw)
            o.append(f'<polyline points="{f(p1[0])},{f(p1[1])} {f(bx)},{f(by)} {f(p2[0])},{f(p2[1])}" fill="none" '
                     f'stroke="{INK}" stroke-width="1" stroke-linecap="round" stroke-linejoin="round"/>')
            o.append('</g>')
            continue

        o.append(f'<g transform="translate({f(x)} {f(y)})">')

        if t == "frame" or sh == "frame":
            o.append(f'<rect x="0" y="0" width="{f(w)}" height="{f(h)}" rx="0" fill="transparent" '
                     f'stroke="{STROKE}" stroke-dasharray="6 4"/>')
        elif t == "text":
            fs = s.get("fontSize", 24)
            txt = s.get("text", "")
            lines = txt.split("\n")
            for i, ln in enumerate(lines):
                o.append(f'<text x="3" y="{f(3 + fs * 0.95 + i * fs * 1.35)}" font-family="{FONT}" '
                         f'font-size="{f(fs)}" fill="{INK}">{esc(ln)}</text>')
        elif sh in ICONS:
            tmpl, ty, tfs = ICONS[sh]
            o.append(tmpl)
            txt = s.get("text", "")
            if txt.strip():
                for i, ln in enumerate(txt.split("\n")):
                    o.append(f'<text x="{f(w / 2)}" y="{f(ty + tfs + i * tfs * 1.35)}" text-anchor="middle" '
                             f'font-family="{FONT}" font-size="{tfs}" fill="{INK}">{esc(ln)}</text>')
        elif sh == "rounded":
            o.append(f'<path d="{rounded_path(w, h)}" fill="{fill}" stroke="{STROKE}"/>')
            if s.get("text", "").strip():
                fs = s.get("fontSize", 16)
                o += text_block(w, h, s["text"], fs, bold=s.get("bold", False))
        else:  # rectangle / fallback
            o.append(f'<rect x="0" y="0" width="{f(w)}" height="{f(h)}" fill="{fill}" stroke="{STROKE}"/>')
            if s.get("text", "").strip():
                o += text_block(w, h, s["text"], s.get("fontSize", 16), bold=s.get("bold", False))

        o.append('</g>')

    o.append("</svg>")
    open(out, "w", encoding="utf-8").write("\n".join(o))
    print(f"wrote {out}  ({W:.0f}x{H:.0f})")


if __name__ == "__main__":
    render(sys.argv[1], sys.argv[2])
