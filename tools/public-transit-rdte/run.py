#!/usr/bin/env python3
"""Bounded open-data metadata probe. Only fixed public NVBW URLs; no private location data."""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path
import urllib.error
import urllib.request

BASE = "https://api.mobidata-bw.de"
SOURCES = {
    "feed_info": "/gtfs/feed_info",
    "nufringen_stops": "/gtfs/stops?stop_name=like.Nufringen*&limit=20",
    "herrenberg_stops": "/gtfs/stops?stop_name=like.Herrenberg*&limit=20",
    "vaihingen_stops": "/gtfs/stops?stop_name=like.Stuttgart-Vaihingen*&limit=20",
    "parking_sources": "/park-api/api/public/v3/sources",
}
MAX_BYTES = 2_000_000


def acquire(name: str) -> dict:
    if name not in SOURCES:
        raise ValueError("SOURCE_NOT_ADMITTED")
    url = BASE + SOURCES[name]
    req = urllib.request.Request(url, headers={"User-Agent": "CommuteCastPublicRDTE/0.1 (+https://github.com/SemperSupra/agent-dispatch)", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=14) as response:
            if response.geturl().split("?", 1)[0] != url.split("?", 1)[0]:
                raise ValueError("REDIRECT_ORIGIN_NOT_ALLOWED")
            if response.status != 200:
                raise ValueError("HTTP_NOT_OK")
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("BODY_EXCEEDS_BUDGET")
            obj = json.loads(raw)
            return {"status": "retrieved", "source": name, "value": summarize(name, obj), "bytes": len(raw)}
    except (urllib.error.URLError, TimeoutError, ValueError, UnicodeError) as exc:
        return {"status": "unavailable", "source": name, "reason": type(exc).__name__}


def summarize(name: str, obj: object) -> dict:
    if name == "feed_info":
        if not isinstance(obj, list) or not obj or not isinstance(obj[0], dict):
            raise ValueError("FEED_SCHEMA")
        entry = obj[0]
        required = ("feed_version", "feed_start_date", "feed_end_date", "feed_publisher_name")
        if not all(isinstance(entry.get(k), str) and entry[k] for k in required):
            raise ValueError("FEED_FIELDS")
        return {k: entry[k] for k in required}
    if name.endswith("stops"):
        if not isinstance(obj, list):
            raise ValueError("STOPS_SCHEMA")
        result = []
        for entry in obj[:20]:
            if not isinstance(entry, dict) or not isinstance(entry.get("stop_name"), str) or not isinstance(entry.get("stop_id"), str):
                raise ValueError("STOP_INVALID")
            loc = entry.get("stop_loc") or {}
            coords = loc.get("coordinates") if isinstance(loc, dict) else None
            if not isinstance(coords, list) or len(coords) != 2 or not all(isinstance(v, (int, float)) for v in coords):
                raise ValueError("STOP_LOCATION_MISSING")
            result.append({"stop_name": entry["stop_name"], "stop_id": entry["stop_id"], "lon": coords[0], "lat": coords[1]})
        return {"matched_stops": len(obj), "stops": result}
    if name == "parking_sources":
        # Source metadata is not proof of actual Nufringen real-time observations.
        if not isinstance(obj, (list, dict)):
            raise ValueError("PARK_SOURCES_SCHEMA")
        return {"schema_class": type(obj).__name__, "claim": "sources_catalog_only", "nufringen_live_occupancy": "UNQUALIFIED"}
    raise ValueError("NOT_KNOWN")


def run() -> dict:
    out = {k: acquire(k) for k in SOURCES}
    valid = out["feed_info"]["status"] == "retrieved"
    return {
        "schema": "public-transit-source-observation/v1",
        "as_of": dt.datetime.now(dt.timezone.utc).isoformat(),
        "data_role": "public_source_qualification_only",
        "sources": out,
        "overall": "GTFS_METADATA_VERIFIED" if valid else "GTFS_METADATA_UNAVAILABLE",
        "realtime_trip_updates": "NOT_QUALIFIED",
        "nufringen_live_parking": "NOT_QUALIFIED",
        "construction_revision_model": "OFFLINE_ONLY",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    opts = parser.parse_args()
    out = Path(opts.out)
    out.mkdir(parents=True, exist_ok=True)
    result = run()
    (out / "public-transit-source-observation.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"overall": result["overall"], "statuses": {n: v["status"] for n, v in result["sources"].items()}, "realtime_trip_updates": "NOT_QUALIFIED", "nufringen_live_parking": "NOT_QUALIFIED"}))
    if result["overall"] != "GTFS_METADATA_VERIFIED":
        raise SystemExit(4)


if __name__ == "__main__":
    main()
