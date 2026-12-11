# Fixed public-transit source qualification

Sanitized no-key/public source discovery for MobiData BW GTFS and ParkAPI metadata; no private routes, coordinates, GPS traces, tokens, CPE records or saved public-transit event history. Only public named stations. This tool is not a journey planner or a real-time parking API.

Run: `python3 -m unittest discover -s tools/public-transit-rdte -p 'test_*.py'`.

Live API use is bounded to 5 exact public endpoints (each <=2 MB and 14 seconds); all live retrieval failures remain explicit. A parking source-catalog listing is *not* a real-time parking measurement; GTFS static feed metadata is *not* real-time vehicle telemetry. No claims of up-to-date connections from feed metadata alone. No private GitHub Actions / no commercial API.
