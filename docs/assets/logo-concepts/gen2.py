import math, os
OUT = os.path.dirname(os.path.abspath(__file__))
C = 128
GREEN, DARK, MID = "#3ddc84", "#0f1a14", "#1f3a2e"
def pt(r, deg, cx=C, cy=C):
    a = math.radians(deg); return cx + r * math.cos(a), cy + r * math.sin(a)
def f(v): return f"{v:.2f}".rstrip("0").rstrip(".")
def p(r, d, cx=C, cy=C):
    x, y = pt(r, d, cx, cy); return f"{f(x)} {f(y)}"
def xy(q): return f"{f(q[0])} {f(q[1])}"

GAP0, GAP1 = -62, -28          # sweep gap on the bezel (upper right)
SWEEP = (GAP0 + GAP1) / 2      # beam leading edge points at the ping
def in_gap(d): return GAP0 - 2 <= ((d + 180) % 360) - 180 <= GAP1 + 2

def cut(P, c, r, ang):
    """point where the line through P at angle `ang` meets circle (c, r), nearest P."""
    u = (math.cos(math.radians(ang)), math.sin(math.radians(ang)))
    d = (P[0] - c[0], P[1] - c[1])
    b = d[0] * u[0] + d[1] * u[1]
    disc = math.sqrt(b * b - (d[0] ** 2 + d[1] ** 2) + r * r)
    t = min((-b + disc, -b - disc), key=abs)
    return P[0] + t * u[0], P[1] + t * u[1]

def s_outline(w=22, rt=29, rb=32, a_top=-28, a_bot=152):
    """custom S: two scan arcs as one filled outline, terminals cut parallel to the sweep."""
    h = w / 2
    ct, cb = (C, 128 - rt), (C, 128 + rb)
    Pt, Pb = pt(rt, a_top, *ct), pt(rb, a_bot, *cb)
    t_out, t_in = cut(Pt, ct, rt + h, SWEEP), cut(Pt, ct, rt - h, SWEEP)
    b_in, b_out = cut(Pb, cb, rb - h, SWEEP), cut(Pb, cb, rb + h, SWEEP)
    j_low, j_high = (C, 128 + h), (C, 128 - h)
    ro, ri, Ro, Ri = rt + h, rt - h, rb + h, rb - h
    return (f"M{xy(t_out)}A{f(ro)} {f(ro)} 0 1 0 {xy(j_low)}"
            f"A{f(Ri)} {f(Ri)} 0 1 1 {xy(b_in)}L{xy(b_out)}"
            f"A{f(Ro)} {f(Ro)} 0 1 0 {xy(j_high)}"
            f"A{f(ri)} {f(ri)} 0 1 1 {xy(t_in)}Z")

def beam(ink):
    """phosphor trail behind the leading edge: stepped wedges, no gradients."""
    out = ""
    for k, op in enumerate((0.38, 0.24, 0.13, 0.06)):
        a1 = SWEEP - k * 15; a0 = a1 - 15
        out += (f'<path d="M{C} {C}L{p(86, a0)}A86 86 0 0 1 {p(86, a1)}Z" '
                f'fill="{ink}" fill-opacity="{op}"/>')
    return out

def mark(ink, ticks=True, with_beam=False, ring_w=8, ping_r=9, s_w=22):
    out = [beam(ink)] if with_beam else []
    if ticks:  # scope bezel: 60 ticks, every 5th long, skipped in the sweep gap
        d = ""
        for i in range(60):
            deg = -90 + i * 6
            if in_gap(deg): continue
            r0 = 96 if i % 5 == 0 else 101
            d += f"M{p(r0, deg)}L{p(108, deg)}"
        out.append(f'<path d="{d}" stroke="{ink}" stroke-width="5" fill="none"/>')
    out.append(f'<path d="M{p(86, GAP1)}A86 86 0 1 1 {p(86, GAP0 + 360)}" stroke="{ink}" stroke-width="{ring_w}" fill="none"/>')
    out.append(f'<circle cx="{f(pt(86, SWEEP)[0])}" cy="{f(pt(86, SWEEP)[1])}" r="{ping_r}" fill="{ink}"/>')
    out.append(f'<path d="{s_outline(s_w)}" fill="{ink}"/>')
    return "".join(out)

def svg(body, title, defs=""):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img">'
            f'<title>{title}</title>{defs}{body}</svg>\n')

tile = f'<rect width="256" height="256" rx="52" fill="{DARK}"/><rect x="6" y="6" width="244" height="244" rx="47" fill="none" stroke="{MID}" stroke-width="4"/>'
open(f"{OUT}/s-seal-black.svg", "w").write(svg(mark("#000"), "Security Agent"))
open(f"{OUT}/s-seal-green.svg", "w").write(svg(mark(GREEN), "Security Agent"))
open(f"{OUT}/s-seal-tile.svg", "w").write(svg(tile + mark(GREEN, with_beam=True), "Security Agent"))
# small cut for 16-32 px: no ticks, no beam, heavier strokes
open(f"{OUT}/s-seal-small.svg", "w").write(svg(tile + mark(GREEN, ticks=False, ring_w=14, ping_r=13, s_w=26), "Security Agent"))

# stamp variant (docs/README hero only): poster's rubber-stamp ink filter, slight tilt
ink = ('<defs><filter id="ink" x="-10%" y="-10%" width="120%" height="120%">'
       '<feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed="7" result="n"/>'
       '<feColorMatrix in="n" type="matrix" values="0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 -5 4.15" result="holes"/>'
       '<feComposite in="SourceGraphic" in2="holes" operator="in" result="speck"/>'
       '<feTurbulence type="turbulence" baseFrequency="0.05" numOctaves="2" seed="3" result="w"/>'
       '<feDisplacementMap in="speck" in2="w" scale="2.4"/></filter></defs>')
paper = '<rect width="256" height="256" fill="#14201a"/>'
open(f"{OUT}/s-seal-stamp.svg", "w").write(svg(
    paper + f'<g filter="url(#ink)" transform="translate(128 128) rotate(-8) scale(0.9) translate(-128 -128)">{mark(GREEN)}</g>', "Security Agent stamp", ink))
print("ok")
