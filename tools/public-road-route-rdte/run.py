#!/usr/bin/env python3
"""Bounded, zero-secret public road API qualification rep.

Everything here is public geography and open API evidence. The demo routing
profile is *not* real-time traffic data, and spatial roadwork proximity is *not*
proof of directionally affected routing or quantified delay.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import math
import os
import pathlib
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "OpenRoadRouteQualification/0.1 (+https://github.com/SemperSupra/agent-dispatch)"
# OSM public Kuppingen village centroid and US Army public Patch street reference.
# Neither represents a private residence, base interior or recorded trip.
ANCHORS = {
    "Kuppingen village center": (8.84312, 48.61075),
    "Patch public street reference": (9.0868087, 48.732711),
}
OSRM = "https://routing.openstreetmap.de/routed-car/route/v1/driving/"
OSRM_FALLBACK = "https://router.project-osrm.org/route/v1/driving/"
ROADWORKS = "https://api.mobidata-bw.de/datasets/traffic/roadworks/roadworks_geojson.json"
MAX_ROUTE_BYTES = 4_000_000
MAX_ROADWORK_BYTES = 14_000_000
MAX_CANDIDATES = 160
MAX_FETCHES = 7
MAX_SECONDS = 12
# Public locality reference. A forced-via route is a *candidate*, not an optimizer result.
HOLZGERLINGEN = (9.016, 48.639)
HILDRIZHAUSEN = (8.97020, 48.62534)


class SourceFailure(ValueError):
    pass


def fetch_json(url: str, cap: int, *, opener=urllib.request.urlopen):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with opener(req, timeout=MAX_SECONDS) as resp:
            if resp.status != 200:
                raise SourceFailure(f"HTTP_{resp.status}")
            data = resp.read(cap + 1)
    except (TimeoutError, urllib.error.URLError, OSError) as exc:
        raise SourceFailure(f"FETCH_FAILED:{type(exc).__name__}") from exc
    if not data or len(data) > cap:
        raise SourceFailure("SIZE_BOUND")
    try:
        return json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SourceFailure("BAD_JSON") from exc


def latlon_safe(lon, lat):
    return (isinstance(lon, (int, float)) and not isinstance(lon, bool) and
            isinstance(lat, (int, float)) and not isinstance(lat, bool) and
            math.isfinite(lon) and math.isfinite(lat) and
            -180 <= lon <= 180 and -90 <= lat <= 90)


def parse_routes(doc, direction: str):
    if not isinstance(doc, dict) or doc.get("code") != "Ok":
        raise SourceFailure("ROUTE_NOT_OK")
    routes = doc.get("routes")
    if not isinstance(routes, list) or not routes:
        raise SourceFailure("NO_ROUTE")
    accepted = []
    for i, r in enumerate(routes[:4]):
        try:
            dur, dist = float(r["duration"]), float(r["distance"])
            coords = r["geometry"]["coordinates"]
            if not (math.isfinite(dur) and 60 < dur < 6*3600 and math.isfinite(dist) and 1000 < dist < 150000):
                continue
            if not isinstance(coords, list) or not 2 <= len(coords) <= 12000:
                continue
            if any(not (isinstance(c, list) and len(c) >= 2 and latlon_safe(c[0], c[1])) for c in coords):
                continue
            roads = []
            for leg in r.get("legs", []):
                for step in leg.get("steps", []):
                    name = step.get("name", "")
                    if isinstance(name, str) and name and name not in roads:
                        roads.append(name[:75])
            accepted.append({"id": f"{direction}-{i+1}", "direction": direction,
                             "duration_seconds": round(dur, 1), "distance_m": round(dist, 1),
                             "coordinates": [[round(c[0], 6), round(c[1], 6)] for c in coords],
                             "road_names": roads[:22], "qualification": "static_osrm_profile_not_live_traffic"})
        except (TypeError, ValueError, KeyError, OverflowError):
            continue
    if not accepted:
        raise SourceFailure("NO_VALID_ROUTE")
    return accepted


def haversine_m(a,b):
    lo1, la1 = a[:2]; lo2, la2 = b[:2]
    r1, r2 = math.radians(la1), math.radians(la2)
    dr, dl = r2-r1, math.radians(lo2-lo1)
    z = math.sin(dr/2)**2 + math.cos(r1)*math.cos(r2)*math.sin(dl/2)**2
    return 12742000 * math.asin(min(1, math.sqrt(z)))


def point_seg_dist_m(point, a, b):
    """Local equirectangular projection; bounded region, segment-aware."""
    lat0 = math.radians(point[1]); scale_x = 111320 * math.cos(lat0)
    scale_y = 111320
    x, y = point[0]*scale_x, point[1]*scale_y
    ax, ay = a[0]*scale_x, a[1]*scale_y
    bx, by = b[0]*scale_x, b[1]*scale_y
    den = (bx-ax)**2 + (by-ay)**2
    t = max(0, min(1, ((x-ax)*(bx-ax)+(y-ay)*(by-ay))/den)) if den > 0 else 0
    return math.hypot(x-(ax+t*(bx-ax)), y-(ay+t*(by-ay)))


def line_candidates(geometry):
    if not isinstance(geometry, dict):
        return []
    ty = geometry.get("type")
    co = geometry.get("coordinates", [])
    if ty == "LineString" and isinstance(co, list):
        return [co]
    if ty == "MultiLineString" and isinstance(co, list):
        return co
    if ty == "Point" and isinstance(co, list):
        return [[co]]
    return []


def event_time_valid(p, on: dt.datetime):
    a, b = p.get("starttime"), p.get("endtime")
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        t1, t2 = dt.datetime.fromisoformat(a), dt.datetime.fromisoformat(b)
    except ValueError:
        return False
    if not t1.tzinfo or not t2.tzinfo or t1 > t2:
        return False
    return t1 <= on <= t2


def events_near_route(doc, coords, on: dt.datetime, *, corridor_m=250):
    """Spatial *candidate* only. Parallel roads/grade separated routes false-positive."""
    if not isinstance(doc, dict) or doc.get("type") != "FeatureCollection":
        raise SourceFailure("GEOJSON_SCHEMA")
    features = doc.get("features")
    if not isinstance(features, list):
        raise SourceFailure("GEOJSON_FEATURES")
    if len(coords) < 2 or not (0 < corridor_m <= 2000):
        raise ValueError("bad route or buffer")
    near=[]
    lon_min, lon_max = min(c[0] for c in coords)-.015, max(c[0] for c in coords)+.015
    lat_min, lat_max = min(c[1] for c in coords)-.015, max(c[1] for c in coords)+.015
    for f in features:
        if not isinstance(f, dict): continue
        p=f.get("properties")
        if not isinstance(p, dict) or not event_time_valid(p,on):continue
        geometries=line_candidates(f.get("geometry"))
        nearpoint=None
        nearest=float('inf')
        for line in geometries:
            if not isinstance(line, list) or len(line)>8000:continue
            for pt in line[::max(1,len(line)//400)]:
                if not (isinstance(pt,list) and len(pt)>=2 and latlon_safe(pt[0],pt[1])):continue
                if not (lon_min<=pt[0]<=lon_max and lat_min<=pt[1]<=lat_max):continue
                # Bounded sample of routing segments for long polylines.
                stride=max(1,len(coords)//1200)
                for j in range(0,len(coords)-1,stride):
                    d=point_seg_dist_m(pt,coords[j],coords[min(j+stride,len(coords)-1)])
                    if d<nearest:nearest=d;nearpoint=pt
        if nearest <= corridor_m and nearpoint is not None:
            near.append({"id":str(p.get("id",""))[:90],"street":str(p.get("street","unknown"))[:100],
                         "type":str(p.get("type","unknown"))[:60],
                         "direction":str(p.get("direction","UNKNOWN"))[:40],
                         "description":str(p.get("description",""))[:230],
                         "distance_m":round(nearest),"location":nearpoint[:2],
                         "starttime":p.get("starttime"),"endtime":p.get("endtime"),
                         "classification":"NEAR_ROUTE_ONLY_NOT_TOPOLOGICALLY_CONFIRMED"})
            if len(near)>=MAX_CANDIDATES:break
    return sorted(near,key=lambda v:v["distance_m"])


def route_request(a,b,base=OSRM,via=None):
    chain = [a] + ([via] if via is not None else []) + [b]
    coords=";".join(f"{p[0]:.6f},{p[1]:.6f}" for p in chain)
    query=urllib.parse.urlencode({"alternatives":"3","overview":"full","geometries":"geojson","steps":"true"})
    return base+coords+"?"+query


def map_html(data):
    """Standalone SVG route map. No external tile/CDN or live JS API."""
    routes=data.get("routes",[])
    points=[p for r in routes for p in r["coordinates"]]
    if not points: return "<h1>No validated route geometry available</h1>"
    lo0,lo1=min(p[0] for p in points),max(p[0] for p in points)
    la0,la1=min(p[1] for p in points),max(p[1] for p in points)
    W,H=1200,680; margin=65
    midlat=(la0+la1)/2; pxratio=math.cos(math.radians(midlat))
    xspan=max(0.001,(lo1-lo0)*pxratio); yspan=max(.001,la1-la0)
    scale=min((W-2*margin)/xspan,(H-2*margin)/yspan)
    offx=(W-xspan*scale)/2;offy=(H-yspan*scale)/2
    def pos(p): return (offx+(p[0]-lo0)*pxratio*scale, H-(offy+(p[1]-la0)*scale))
    shapes=[]
    for idx,r in enumerate(routes):
        palette=("#2277dd","#20a397","#925bd4","#d08c29")
        color=palette[idx%len(palette)]
        seq=" ".join(("M" if i==0 else "L")+f"{pos(p)[0]:.1f},{pos(p)[1]:.1f}" for i,p in enumerate(r["coordinates"]))
        stroke=7 if idx in (0,len(routes)//2) else 4
        shapes.append(f'<path d="{seq}" stroke="#111827" stroke-width="{stroke+3}" opacity="0.36"/><path d="{seq}" stroke="{color}" stroke-width="{stroke}" opacity="0.9"><title>{html.escape(r["id"])} — {round(r["duration_seconds"]/60,1)} min static profile, not traffic forecast</title></path>')
        for e in r.get("nearby_roadworks",[])[:20]:
            x,y=pos(e["location"])
            tip=html.escape(f'{e["street"]}: {e["type"]}; {e["direction"]}; {e["distance_m"]}m nearby; impact unconfirmed')
            shapes.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="10" fill="#ffb347" stroke="#7c2d12" stroke-width="2"><title>{tip}</title></circle>')
    markers=[]
    for name,p in ANCHORS.items():
        x,y=pos(p)
        markers.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="12" stroke="white" stroke-width="4" fill="#1f2937"/><text x="{x+15:.1f}" y="{y-15:.1f}" fill="#172033" font-size="20" font-weight="700">{html.escape(name)}</text>')
    rows="".join(f'<tr><td>{html.escape(r["id"])}</td><td>{r["distance_m"]/1000:.1f} km</td><td>{r["duration_seconds"]/60:.1f} min</td><td>{len(r.get("nearby_roadworks",[]))} nearby</td><td>Traffic speed unknown</td></tr>' for r in routes)
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Public Route Alternative Qualification</title><style>body{{margin:0;font:15px system-ui,Arial;background:#f7f9fc;color:#182132}}main{{max-width:1250px;margin:auto;padding:16px}}svg{{background:#ebf1f8;width:100%;height:auto;border-radius:12px;border:1px solid #ccd6e0}}path{{fill:none;stroke-linecap:round;stroke-linejoin:round}}table{{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}}td,th{{padding:8px;border-bottom:1px solid #ddd;text-align:left}}small{{color:#485467}}.warning{{padding:12px;border:1px solid #ad6d00;border-radius:9px;background:#fff7e2}}@media(max-width:600px){{body{{font-size:12px}}th,td{{padding:5px}}}}</style><main><h1>Road alternatives: Kuppingen ↔ Patch area</h1><p class="warning"><strong>Not a live traffic map.</strong> Blue/teal/purple paths are distinct open-routing alternatives; amber circles mark <em>nearby</em> scheduled roadwork candidates. Uncolored road segments have <em>unknown</em> traffic, not confirmed free flow. Geographic coordinates are public locality references, not private addresses. No actual route-specific speed observations or departure-time predictions were obtained.</p><svg viewBox="0 0 {W} {H}" role="img" aria-label="Route alternatives and nearby roadworks on approximate coordinate map">{''.join(shapes)}{''.join(markers)}</svg><p><small>Geographic projection without basemap: route shapes from OSRM public open road graph; event geometry from MobiData BW. Road-event proximity requires directed road topology review. Times are static routing-profile ETAs, not traffic-aware. Results source as of {html.escape(data['generated_utc'])}.</small></p><h2>Route candidates in each direction</h2><table><thead><tr><th>Candidate</th><th>Distance</th><th>Static ETA</th><th>Roadworks</th><th>Traffic status</th></tr></thead><tbody>{rows}</tbody></table><h2>Departure optimization status</h2><p>No defensible time-of-day optimal departure is available until timestamped, directed speed or measured trip data is admitted. Show weather/roadworks signals separately from static ETA. Traffic peak scenarios are not real observed speeds.</p><p><small>Sources: <a href="https://project-osrm.org/docs/">OSRM</a>, <a href="https://api.mobidata-bw.de/">MobiData BW</a>, public OSM/US Army landmarks. OpenStreetMap contributors (ODbL).</small></p></main></html>'''


def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",default="out")
    ap.add_argument("--mock",action="store_true",help="Run deterministic offline smoke test")
    args=ap.parse_args(argv)
    out=pathlib.Path(args.out)
    out.mkdir(parents=True,exist_ok=True)
    now=dt.datetime.now(dt.timezone.utc)
    result={"schema":"public-road-route-rdte/v1", "generated_utc":now.isoformat(),
            "source_methods":{"routing":"OSRM public demo static car profile", "events":"MobiData BW official roadworks GeoJSON"},
            "route_anchor_type":"PUBLIC_PLACE_ONLY", "traffic_actual_speed":"NOT_OBSERVED", "best_departure":"UNQUALIFIED",
            "routes":[],"failures":[],"fetches":0}
    if args.mock:
        # Public fiction only; make this independent of real route geography.
        fixture={"code":"Ok","routes":[{"duration":1200,"distance":12000,"geometry":{"coordinates":[[8.84,48.61],[8.93,48.67],[9.08,48.73]]},"legs":[]}]}
        result["routes"]=parse_routes(fixture,"fictional-test")
        result["mode"]="OFFLINE_SYNTHETIC"
    else:
        result["mode"]="LIVE_PUBLIC_BASELINE_NO_TRAFFIC"
        anchors=list(ANCHORS.values())
        for direction,a,b in [("outbound",anchors[0],anchors[1]),("return",anchors[1],anchors[0])]:
            try:
                result["fetches"]+=1
                docs=fetch_json(route_request(a,b),MAX_ROUTE_BYTES)
                candidates=parse_routes(docs,direction)
                result["routes"].extend(candidates)
                # If graph-derived alternatives are missing, explicitly test a different
                # legally routed, forced-via public town-center corridor. This is NOT a
                # provider-recommended or time-optimized alternative.
                if len(candidates)<2:
                    for name, via in (("Hildrizhausen", HILDRIZHAUSEN), ("Holzgerlingen", HOLZGERLINGEN)):
                        time.sleep(1.3)
                        result["fetches"]+=1
                        try:
                            forced=fetch_json(route_request(a,b,via=via),MAX_ROUTE_BYTES)
                            for v in parse_routes(forced,direction+"-via-"+name)[:1]:
                                v["variant"]="FORCED_VIA_TOWN_CENTER_NOT_OPTIMIZED"
                                result["routes"].append(v)
                        except SourceFailure as e:
                            result["failures"].append({"source":"OSRM","direction":direction+"-via-"+name,"code":str(e)})
            except SourceFailure as e:
                result["failures"].append({"source":"OSRM","direction":direction,"code":str(e)})
            time.sleep(1.3)  # demo fair-use 1 request per second
        # All local routes have publication UTC and date validity, not live speed.
        if result["routes"]:
            try:
                result["fetches"]+=1
                events=fetch_json(ROADWORKS,MAX_ROADWORK_BYTES)
                on=dt.datetime(2026,12,14,7,tzinfo=dt.timezone(dt.timedelta(hours=1)))
                for r in result["routes"]:
                    r["nearby_roadworks"]=events_near_route(events,r["coordinates"],on)
                result["event_query_date"]="2026-12-14T07:00:00+01:00"
            except SourceFailure as e:
                result["failures"].append({"source":"MobiData BW","code":str(e)})
    (out/"result.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    (out/"map.html").write_text(map_html(result),encoding="utf-8")
    directions={d:sum(r["direction"].startswith(d) for r in result["routes"]) for d in ("outbound","return")}
    brief={"status":"LIVE_BASELINE_OBTAINED" if all(directions.values()) and not args.mock else ("OFFLINE_SYNTHETIC" if args.mock else "BLOCKED_OR_INCOMPLETE"),
           "route_count":len(result["routes"]),"direction_counts":directions,
           "routes":[{"id":r["id"],"distance_km":round(r["distance_m"]/1000,2),"static_minutes":round(r["duration_seconds"]/60,1),"nearby_roadworks":len(r.get("nearby_roadworks",[]))} for r in result["routes"]],"failures":result["failures"],
           "traffic_measurement":"NONE", "time_optimal":"UNQUALIFIED"}
    (out/"summary.json").write_text(json.dumps(brief,indent=2),encoding="utf-8")
    print(json.dumps(brief,sort_keys=True))
    # Return nonzero if actual non-mock route data was unavailable.
    return 0 if args.mock or all(directions.values()) else 3

if __name__=="__main__":
    raise SystemExit(main())
