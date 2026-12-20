#!/usr/bin/env python3
"""Pack the world outline for the gateway map (`crates/am-app-api/ui/world.json`).

Source: Natural Earth 1:50m physical land and admin-0 land boundary lines (public
domain, https://www.naturalearthdata.com), GeoJSON from the natural-earth-vector repo:

    geojson/ne_50m_land.geojson
    geojson/ne_50m_admin_0_boundary_lines_land.geojson

Each line is simplified (Douglas-Peucker, tolerance in degrees), rounded to 1/scale
degree and delta-encoded as [lng, lat] integer pairs. The shipped file was made with

    pack.py ne_50m_land.geojson ne_50m_admin_0_boundary_lines_land.geojson 0.02 100 world.json

(about 2 km tolerance, 0.01 degree steps, 275 KB).
"""
import json, sys
def dp(pts, tol):
    if len(pts) < 3: return pts
    keep=[False]*len(pts); keep[0]=keep[-1]=True
    st=[(0,len(pts)-1)]
    while st:
        a,b=st.pop()
        ax,ay=pts[a]; bx,by=pts[b]; dx,dy=bx-ax,by-ay; L=(dx*dx+dy*dy)**.5
        best,bi=0,None
        for i in range(a+1,b):
            px,py=pts[i]
            d=abs(dy*(px-ax)-dx*(py-ay))/L if L else ((px-ax)**2+(py-ay)**2)**.5
            if d>best: best,bi=d,i
        if bi is not None and best>tol:
            keep[bi]=True; st+=[(a,bi),(bi,b)]
    return [p for p,k in zip(pts,keep) if k]
def lines(gj):
    for f in json.load(open(gj))['features']:
        g=f['geometry']; t=g['type']; c=g['coordinates']
        if t=='Polygon': yield from c
        elif t=='MultiPolygon':
            for p in c: yield from p
        elif t=='LineString': yield c
        elif t=='MultiLineString': yield from c
def pack(gj, tol, q):
    out=[]
    for ln in lines(gj):
        s=dp([tuple(p[:2]) for p in ln], tol)
        if len(s)<2: continue
        enc=[]; px=py=0
        for x,y in s:
            ix,iy=round(x*q),round(y*q)
            if enc and ix==px and iy==py: continue
            enc += [ix-px, iy-py]; px,py=ix,iy
        if len(enc)>=4: out.append(enc)
    return out
land, borders, tol, q = sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4])
d={"scale":q,"land":pack(land,tol,q),"borders":pack(borders,tol,q)}
s=json.dumps(d,separators=(',',':'))
open(sys.argv[5],'w').write(s)
print(len(s))
