import math, os
OUT = os.path.dirname(os.path.abspath(__file__))
C = 128
def pt(r, deg, cx=C, cy=C):
    a = math.radians(deg)
    return cx + r * math.cos(a), cy + r * math.sin(a)
def f(v): return f"{v:.2f}".rstrip("0").rstrip(".")
def svg(body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" role="img">'
            f'<title>{title}</title>{body}</svg>\n')

def scallop(cx, cy, r, n, bump):
    """closed path: n points on circle r joined by outward arcs of radius `bump`."""
    pts = [pt(r, -90 + i * 360 / n, cx, cy) for i in range(n)]
    d = f"M{f(pts[0][0])} {f(pts[0][1])}"
    for p in pts[1:] + [pts[0]]:
        d += f"A{bump} {bump} 0 0 1 {f(p[0])} {f(p[1])}"
    return d + "Z"

def circle(cx, cy, r):
    return f"M{f(cx-r)} {f(cy)}a{r} {r} 0 1 0 {2*r} 0a{r} {r} 0 1 0 {-2*r} 0Z"

# A: inspection seal -- scalloped edge, ring gap, knocked-out A in the core
def poly(pts): return "M" + "L".join(f"{f(x)} {f(y)}" for x, y in pts) + "Z"
S=0.76
def sc(P): return [(128+(x-128)*S,128+(y-128)*S+4) for x,y in P]
A_out = [(116,66),(140,66),(182,190),(158,190),(149.2,164),(106.8,164),(98,190),(74,190)]
A_in = [(128,101.5),(141.7,142),(114.3,142)]
def ring_hole(ro, ri, g0, g1):
    p=lambda r,d: f"{f(pt(r,d)[0])} {f(pt(r,d)[1])}"
    return f"M{p(ro,g1)}A{ro} {ro} 0 1 1 {p(ro,g0+360)}L{p(ri,g0+360)}A{ri} {ri} 0 1 0 {p(ri,g1)}Z"
a = scallop(C, C, 104, 24, 15) + ring_hole(88, 78, -68, -22) + poly(sc(A_out)) + poly(sc(A_in))
open(f"{OUT}/h-hybrid.svg", "w").write(svg(f'<path fill="#000" fill-rule="evenodd" d="{a}"/>', "Security Agent seal"))

# B: certificate corner marks around radar rings with a sweep gap
def ring(r, w, g0=-72, g1=-18):
    s = pt(r, g1); e = pt(r, g0 + 360)
    return (f'<path d="M{f(s[0])} {f(s[1])}A{r} {r} 0 1 1 {f(e[0])} {f(e[1])}" '
            f'fill="none" stroke="#000" stroke-width="{w}"/>')
k = 16; arm = 48; w = 14
brackets = "".join(
    f'M{x} {y + sy * arm}V{y}H{x + sx * arm}'
    for (x, y, sx, sy) in [(k, k, 1, 1), (256 - k, k, -1, 1), (k, 256 - k, 1, -1), (256 - k, 256 - k, -1, -1)])
b = (f'<path d="{brackets}" fill="none" stroke="#000" stroke-width="{w}"/>'
     + ring(50, 14) + ring(80, 14)
     + f'<circle cx="{C}" cy="{C}" r="20" fill="#000"/>')
open(f"{OUT}/b-frame.svg", "w").write(svg(b, "Security Agent frame"))

# C: certificate sheet with dog-ear, inner border and knocked-out rosette
x0,y0,x1,y1,d = 52,20,204,236,46
sheet = poly([(x0,y0),(x1-d,y0),(x1,y0+d),(x1,y1),(x0,y1)])
ix0,iy0,ix1,iy1,id_ = 66,34,190,222,32
border = poly([(ix0,iy0),(ix1-id_,iy0),(ix1,iy0+id_),(ix1,iy1),(ix0,iy1)])
border_in = poly([(ix0+7,iy0+7),(ix1-id_-2,iy0+7),(ix1-7,iy0+id_+2),(ix1-7,iy1-7),(ix0+7,iy1-7)])
def offset_poly(P, w):
    import math
    def unit(a,b):
        dx,dy=b[0]-a[0],b[1]-a[1]; L=math.hypot(dx,dy); return dx/L,dy/L
    d1=unit(P[0],P[1]); d2=unit(P[1],P[2])
    n1=(-d1[1],d1[0]); n2=(-d2[1],d2[0]); h=w/2
    def side(sg):
        a=(P[0][0]+sg*h*n1[0],P[0][1]+sg*h*n1[1])
        e=(P[2][0]+sg*h*n2[0],P[2][1]+sg*h*n2[1])
        b1=(P[1][0]+sg*h*n1[0],P[1][1]+sg*h*n1[1]); b2=(P[1][0]+sg*h*n2[0],P[1][1]+sg*h*n2[1])
        # miter: intersect line a+t*d1 with line b2+u*d2
        det=d1[0]*(-d2[1])-d1[1]*(-d2[0])
        t=((b2[0]-a[0])*(-d2[1])-(b2[1]-a[1])*(-d2[0]))/det
        m=(a[0]+t*d1[0],a[1]+t*d1[1])
        return a,m,e
    A,M,E=side(1); A2,M2,E2=side(-1)
    return [A,M,E,E2,M2,A2]
tick = offset_poly([(88,150),(114,176),(170,102)], 24)
c = sheet + border + border_in + poly(tick)
open(f"{OUT}/c-rosette.svg", "w").write(svg(f'<path fill="#000" fill-rule="evenodd" d="{c}"/>', "Security Agent certificate"))
print("ok")
