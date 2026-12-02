"""Security Agent logo kit: symbol variants + outlined lockups, written to docs/brand."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen
import gen2
from gen2 import mark, svg, GREEN, DARK, MID

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
OUT = f"{REPO}/docs/brand"
FONT = f"{REPO}/ui/node_modules/@fontsource-variable/public-sans/files/public-sans-latin-wght-normal.woff2"
INK, PAPER, STOCK = "#16241d", "#e2eae4", "#eef2ea"
for d in ("symbol", "lockups"): os.makedirs(f"{OUT}/{d}", exist_ok=True)

font = instantiateVariableFont(TTFont(FONT), {"wght": 800})
gs, cmap = font.getGlyphSet(), font.getBestCmap()
UPM, CAP = font["head"].unitsPerEm, font["OS/2"].sCapHeight

def f(v): return f"{v:.1f}".rstrip("0").rstrip(".")

def text_path(text, cap_px, x, baseline, track_em=-0.015):
    s = cap_px / CAP
    pen, bp = SVGPathPen(gs, ntos=f), BoundsPen(gs)
    cx = x
    for ch in text:
        g = cmap[ord(ch)]
        for target in (pen, bp):
            gs[g].draw(TransformPen(target, (s, 0, 0, -s, cx, baseline)))
        cx += gs[g].width * s + track_em * UPM * s
    return pen.getCommands(), bp.bounds   # bounds = real ink (xmin, ymin, xmax, ymax)

def write(path, body, w, h, title="Security Agent", x0=0, y0=0):
    open(path, "w").write(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{f(x0)} {f(y0)} {f(w)} {f(h)}" width="{f(w)}" height="{f(h)}" role="img">'
        f'<title>{title}</title>{body}</svg>\n')

# ---- symbol masters -------------------------------------------------------
tile = f'<rect width="256" height="256" rx="52" fill="{DARK}"/><rect x="6" y="6" width="244" height="244" rx="47" fill="none" stroke="{MID}" stroke-width="4"/>'
sym = {
    "symbol-green": mark(GREEN, with_beam=True),       # on dark backgrounds
    "symbol-bezel": mark(MID),                          # on light backgrounds
    "symbol-black": mark("#000"),
    "symbol-white": mark("#fff"),
    "app-icon": tile + mark(GREEN, with_beam=True),
    "symbol-small": tile + mark(GREEN, ticks=False, ring_w=14, ping_r=13, s_w=26),
    "symbol-small-mark": mark(GREEN, ticks=False, ring_w=14, ping_r=13, s_w=26),
}
for name, body in sym.items():
    write(f"{OUT}/symbol/{name}.svg", body, 256, 256)
import shutil; shutil.copyfile(f"{gen2.OUT}/s-seal-stamp.svg", f"{OUT}/symbol/stamp.svg")

# ---- lockups --------------------------------------------------------------
CAP_PX = 84                 # cap height = 1/3 of the symbol
GAP = 40                    # symbol ink edge (236) to wordmark
schemes = {                 # name: (symbol ink, beam, text ink)
    "on-dark": (GREEN, True, PAPER),
    "on-light": (MID, False, INK),
    "black": ("#000", False, "#000"),
    "white": ("#fff", False, "#fff"),
}
PAD = 20                    # same margin the symbol has inside its 256 canvas
SYM = (20, 20, 236, 236)    # symbol ink box (tick bezel)

def fit(path, body, *boxes):
    """write with a viewBox fitted to the union of ink boxes plus PAD."""
    x0 = min(b[0] for b in boxes) - PAD; y0 = min(b[1] for b in boxes) - PAD
    x1 = max(b[2] for b in boxes) + PAD; y1 = max(b[3] for b in boxes) + PAD
    write(path, body, x1 - x0, y1 - y0, x0=x0, y0=y0)

# horizontal: caps centred on the symbol centre
d, hb = text_path("Security Agent", CAP_PX, 236 + GAP, 128 + CAP_PX / 2)
# stacked: wordmark 44 below the symbol ink, ink-centred on the symbol axis
cap2 = 56
_, mb = text_path("Security Agent", cap2, 0, 0)
d2, sb = text_path("Security Agent", cap2, 128 - (mb[0] + mb[2]) / 2, 236 + 44 + cap2)
# wordmark only
d3, wb = text_path("Security Agent", CAP_PX, 0, CAP_PX)
for scheme, (s_ink, beam, t_ink) in schemes.items():
    m = mark(s_ink, with_beam=beam)
    fit(f"{OUT}/lockups/horizontal-{scheme}.svg", f'{m}<path d="{d}" fill="{t_ink}"/>', SYM, hb)
    fit(f"{OUT}/lockups/stacked-{scheme}.svg", f'{m}<path d="{d2}" fill="{t_ink}"/>', SYM, sb)
    fit(f"{OUT}/lockups/wordmark-{scheme}.svg", f'<path d="{d3}" fill="{t_ink}"/>', wb)
print("kit ok")
