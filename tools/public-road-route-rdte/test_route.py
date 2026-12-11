import datetime as dt
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0,str(pathlib.Path(__file__).parent))
import run

class Contracts(unittest.TestCase):
    def test_good_routes(self):
        fixture={"code":"Ok","routes":[{"duration":1450.0,"distance":24000,"geometry":{"coordinates":[[8.84,48.61],[8.91,48.67],[9.08,48.73]]},"legs":[{"steps":[{"name":"B14"},{"name":"A81"}]}]}]}
        routes=run.parse_routes(fixture,"outbound")
        self.assertEqual(len(routes),1)
        self.assertEqual(routes[0]["road_names"],["B14","A81"])
        self.assertEqual(routes[0]["qualification"],"static_osrm_profile_not_live_traffic")
    def test_bad_routes(self):
        for o in ({"code":"NoRoute"},{"code":"Ok","routes":[]},{"code":"Ok","routes":[{"duration":-1,"distance":10000,"geometry":{"coordinates":[]}}]}):
            with self.assertRaises(run.SourceFailure): run.parse_routes(o,"outbound")
    def test_no_fake_speed(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(run.main(["--out",td,"--mock"]),0)
            obj=json.loads((pathlib.Path(td)/"result.json").read_text())
            self.assertEqual(obj["traffic_actual_speed"],"NOT_OBSERVED")
            self.assertEqual(obj["best_departure"],"UNQUALIFIED")
    def test_roadworks_validity(self):
        route=[[8.843,48.61],[8.95,48.68],[9.087,48.733]]
        p={"starttime":"2026-12-01T00:00:00+01:00","endtime":"2027-01-01T00:00:00+01:00","id":"demo","street":"B14","type":"CONSTRUCTION","direction":"ONE_DIRECTION"}
        geo={"type":"FeatureCollection","features":[{"type":"Feature","geometry":{"type":"Point","coordinates":[8.95,48.68]},"properties":p}]}
        data=run.events_near_route(geo,route,dt.datetime(2026,12,14,tzinfo=dt.timezone.utc))
        self.assertEqual(len(data),1)
        self.assertIn("NOT_TOPOLOGICALLY_CONFIRMED",data[0]["classification"])
        self.assertEqual(run.events_near_route(geo,route,dt.datetime(2027,12,14,tzinfo=dt.timezone.utc)),[])
    def test_parallel_road_not_verified(self):
        route=[[9.00,48.65],[9.04,48.69]]
        p={"starttime":"2026-12-01T00:00:00+01:00","endtime":"2027-01-01T00:00:00+01:00"}
        geo={"type":"FeatureCollection","features":[{"geometry":{"type":"Point","coordinates":[9.0201,48.6701]},"properties":p}]}
        near=run.events_near_route(geo,route,dt.datetime(2026,12,14,tzinfo=dt.timezone.utc))
        self.assertEqual(near[0]["classification"],"NEAR_ROUTE_ONLY_NOT_TOPOLOGICALLY_CONFIRMED")
    def test_forced_via_request(self):
        u=run.route_request((8.84,48.61),(9.08,48.73),via=run.HILDRIZHAUSEN)
        self.assertIn("8.970200,48.625340",u)
        self.assertEqual(u.count(";"),2)
    def test_bad_coord(self):
        self.assertFalse(run.latlon_safe(float("nan"),48))
        self.assertFalse(run.latlon_safe(True,48))
        self.assertTrue(run.latlon_safe(8.9,48.7))
    def test_roadwork_time_requires_offset(self):
        self.assertFalse(run.event_time_valid({"starttime":"2026-12-10T09:00:00", "endtime":"2026-12-20T09:00:00"},dt.datetime.now(dt.timezone.utc)))
    def test_fetch_network_failure_failclosed(self):
        with mock.patch.object(run,"fetch_json",side_effect=run.SourceFailure("NO_NETWORK")):
            with mock.patch.object(run.time,"sleep"):
                with tempfile.TemporaryDirectory() as d:
                    self.assertEqual(run.main(["--out",d]),3)
                    j=json.loads((pathlib.Path(d)/"summary.json").read_text())
                    self.assertEqual(j["status"],"BLOCKED_OR_INCOMPLETE")
if __name__=="__main__":unittest.main()
