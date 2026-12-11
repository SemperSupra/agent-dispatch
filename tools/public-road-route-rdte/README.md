# Fixed public route-data qualification harness

This standalone Python stdlib worker uses two publicly listed landmark coordinates in Baden-Württemberg to qualify whether public OSRM/official MobiData roadworks endpoints provide machine-readable data and route alternatives.

- Source: OSRM **static routing profile**, not an observed traffic-speed or future-delay forecast.
- Roadworks: only nearby geometry candidates, NEVER asserted to block a route without lane/direction/topology proof.
- No private coordinates, personal journeys, CPE source or credentials.
- API constraints: OSRM demo maximum one request per second; two calls total, no unbounded retry; one official GeoJSON call.
- A downloadable HTML approximate projection shows route candidates and nearby roadworks with an explicit traffic-unknown legend. It is not a turn-by-turn navigation map and cannot choose an optimal departure from static profiles.

Run `python3 -m unittest -v test_route.py` then `python3 run.py --mock --out out-synthetic`, or `python3 run.py --out out-live` on an authorized network-enabled public executor. Live output includes `map.html`, `result.json`, and `summary.json`.
