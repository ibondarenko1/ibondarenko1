import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import refresh_profile
from profile_store import read, write


class RefreshProfileTests(unittest.TestCase):
    def test_failed_source_rolls_back_without_losing_other_successful_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "registry.json")
            write(path, {"one": 1, "two": 2, "three": 3,
                         "collection_status": {"broken": {
                             "status": "ok", "last_success": "2026-11-20T01:00:00Z"}}})

            def first():
                data = read(path)
                data["one"] = 10
                write(path, data)

            def broken():
                data = read(path)
                data["two"] = 200
                data["discovery"] = {"cursor": "incomplete"}
                write(path, data)
                raise RuntimeError("Incomplete public response")

            def third():
                data = read(path)
                data["three"] = 30
                write(path, data)

            now = dt.datetime(2026, 12, 2, 12, tzinfo=dt.timezone.utc)
            with patch("traceback.print_exc"):
                failed = refresh_profile.run_collectors(
                    [("first", first), ("broken", broken), ("third", third)], path, now)
            self.assertEqual(failed, ["broken"])
            data = read(path)
            self.assertEqual((data["one"], data["two"], data["three"]), (10, 2, 30))
            self.assertNotIn("discovery", data)
            self.assertEqual(data["collection_status"]["broken"]["last_success"],
                             "2026-11-20T01:00:00Z")
            self.assertEqual(data["collection_status"]["broken"]["status"], "error")
            self.assertEqual(data["collection_status"]["third"]["status"], "ok")

    def test_success_clears_previous_error_only_after_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "registry.json")
            write(path, {"collection_status": {"source": {"status": "error", "error": "OldError"}}})
            self.assertEqual(refresh_profile.run_collectors([("source", lambda: None)], path), [])
            status = read(path)["collection_status"]["source"]
            self.assertEqual(status["status"], "ok")
            self.assertNotIn("error", status)
            self.assertEqual(status["last_success"], status["last_attempt"])


if __name__ == "__main__":
    unittest.main()
