import importlib.util
import pathlib
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("probe", pathlib.Path(__file__).with_name("run.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

class PublicSourceContract(unittest.TestCase):
    def test_exact_urls_and_https(self):
        self.assertEqual(len(probe.SOURCES), 5)
        self.assertTrue(probe.BASE.startswith("https://"))
        self.assertTrue(all(path.startswith("/") and ".." not in path for path in probe.SOURCES.values()))
    def test_injected_url_rejected(self):
        with self.assertRaises(ValueError):
            probe.acquire("https://example.com/")
    def test_gtfs_ok(self):
        actual = [{"feed_version":"20261210", "feed_start_date":"2026-09-13", "feed_end_date":"2027-02-27", "feed_publisher_name":"NVBW"}]
        self.assertEqual(probe.summarize("feed_info", actual)["feed_version"],"20261210")
    def test_gtfs_missing_fields(self):
        with self.assertRaises(ValueError): probe.summarize("feed_info", [{}])
    def test_stop_location_lon_lat(self):
        result=probe.summarize("nufringen_stops",[{"stop_id":"de:0:1", "stop_name":"Nufringen", "stop_loc":{"type":"Point","coordinates":[8.8902,48.6204]}}])
        self.assertEqual(result["stops"][0]["lon"],8.8902)
    def test_stop_empty_loc_fails_closed(self):
        with self.assertRaises(ValueError):probe.summarize("nufringen_stops", [{"stop_id":"x","stop_name":"n","stop_loc":None}])
    def test_parking_source_not_live_data(self):
        res = probe.summarize("parking_sources", [{"id":"nufringen"}])
        self.assertEqual(res["nufringen_live_occupancy"],"UNQUALIFIED")
    def test_no_network_in_tests(self):
        with mock.patch.object(probe, "acquire", side_effect=lambda n:{"status":"retrieved" if n=="feed_info" else "unavailable"}):
            self.assertEqual(probe.run()["overall"],"GTFS_METADATA_VERIFIED")
            self.assertEqual(probe.run()["nufringen_live_parking"],"NOT_QUALIFIED")

if __name__ == "__main__": unittest.main()
