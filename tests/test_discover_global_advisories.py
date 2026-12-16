from copy import deepcopy
from datetime import date, datetime, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import discover_global_advisories as discovery

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def record():
    return {"ghsa_id": "GHSA-mr9f-g8qf-4w4j", "cve_id": "CVE-2026-118628",
            "html_url": "https://github.com/advisories/GHSA-mr9f-g8qf-4w4j",
            "type": "reviewed", "published_at": "2026-11-13T02:52:27Z",
            "withdrawn_at": None, "summary": "Public advisory summary.",
            "vulnerabilities": [{"package": {"name": "mlflow"}}],
            "credits": [{"user": {"login": "ibondarenko1"}, "type": "reporter"}]}


def config():
    return {"published_cves": {"entries": []}, "published_advisories": {"entries": []}}


def next_url(**overrides):
    params = {"type": "reviewed", "updated": "2026-11-25..2026-12-02",
              "sort": "updated", "direction": "asc", "per_page": "100", "after": "cursor"}
    params.update(overrides)
    return discovery.ENDPOINT + "?" + urlencode(params)


class GlobalAdvisoryTests(unittest.TestCase):
    def test_structured_public_finder_and_reporter_credits(self):
        for role in ("finder", "reporter"):
            for kind in ("reviewed", "unreviewed"):
                data = record()
                data["credits"][0]["type"] = role
                data["type"] = kind
                entry = discovery.global_entry(data, NOW)
                self.assertEqual(entry["credit"], role)
                self.assertEqual(entry["cve"], "CVE-2026-118628")
                self.assertEqual(entry["source"], data["html_url"])

    def test_draft_unpublished_future_withdrawn_and_unrelated_credit_are_ignored(self):
        for field, value in (("state", "draft"), ("published_at", None),
                             ("published_at", "2027-01-01T00:00:00Z"),
                             ("withdrawn_at", "2026-11-30T00:00:00Z"),
                             ("type", "malware")):
            with self.subTest(field=field, value=value):
                data = record()
                data[field] = value
                self.assertIsNone(discovery.global_entry(data, NOW))
        for credit in ({"type": "analyst", "user": {"login": "ibondarenko1"}},
                       {"type": "reporter", "user": {"login": "someone-else"}}):
            data = record()
            data["credits"] = [credit]
            data["description"] = "Ievgen Bondarenko ibondarenko1"
            self.assertIsNone(discovery.global_entry(data, NOW))

    def test_missing_package_uses_source_repository(self):
        data = record()
        data["vulnerabilities"] = []
        data["source_code_location"] = "https://github.com/mlflow/mlflow"
        self.assertEqual(discovery.global_entry(data, NOW)["product"], data["source_code_location"])

    def test_invalid_source_or_cve_fails(self):
        for field, value in (("html_url", "https://example.org/GHSA-mr9f-g8qf-4w4j"),
                             ("cve_id", "RESERVED")):
            data = record()
            data[field] = value
            with self.assertRaises(ValueError):
                discovery.global_entry(data, NOW)

    def test_missing_credit_identity_does_not_break_a_batch(self):
        data = record()
        data["credits"].insert(0, {"user": None, "type": "reporter"})
        self.assertIsNotNone(discovery.global_entry(data, NOW))
        data["credits"] = None
        self.assertIsNone(discovery.global_entry(data, NOW))

    def test_follows_all_pages_and_preserves_public_filters(self):
        responses = [(json.dumps([record()]).encode(), {"Link": '<' + next_url() + '>; rel="next"'}),
                     (b'[]', {})]
        with patch.object(discovery, "get", side_effect=responses) as fetch:
            found = list(discovery.global_advisories("reviewed", date(2026, 11, 25), NOW.date()))
        self.assertEqual(len(found), 1)
        self.assertEqual(fetch.call_count, 2)
        self.assertTrue(all(call.kwargs["authenticated"] for call in fetch.call_args_list))

    def test_changed_filter_host_and_loop_links_fail(self):
        for url in (next_url(type="unreviewed"), next_url().replace("api.github.com", "example.org")):
            with patch.object(discovery, "get", return_value=(b'[]', {"Link": '<' + url + '>; rel="next"'})):
                with self.assertRaisesRegex(ValueError, "pagination URL"):
                    list(discovery.global_advisories("reviewed", date(2026, 11, 25), NOW.date()))
        response = (b'[]', {"Link": '<' + next_url() + '>; rel="next"'})
        with patch.object(discovery, "get", return_value=response) as fetch:
            with self.assertRaisesRegex(ValueError, "pagination URL"):
                list(discovery.global_advisories("reviewed", date(2026, 11, 25), NOW.date()))
        self.assertEqual(fetch.call_count, 2)

    def test_both_types_scanned_and_initial_cursor_persisted(self):
        data = config()
        with patch.object(discovery, "global_advisories", side_effect=[[record()], []]) as scan:
            credited, scanned = discovery.refresh(data, NOW, is_published=lambda _: True)
        self.assertEqual((credited, scanned), (1, 1))
        self.assertEqual([call.args[0] for call in scan.call_args_list], ["reviewed", "unreviewed"])
        self.assertTrue(all(call.args[1] == date(2026, 11, 25) for call in scan.call_args_list))
        self.assertEqual(data["discovery"]["global_advisories"]["completed_through"], "2026-12-02")
        self.assertEqual(len(data["published_cves"]["entries"]), 1)

    def test_cursor_backfills_outage_with_three_day_overlap(self):
        data = config()
        data["discovery"] = {"global_advisories": {"completed_through": "2026-10-01"}}
        with patch.object(discovery, "global_advisories", return_value=[]) as scan:
            discovery.refresh(data, NOW)
        self.assertTrue(all(call.args[1] == date(2026, 9, 28) for call in scan.call_args_list))

    def test_page_or_cve_failure_preserves_registry_and_checkpoint(self):
        for cve_failure in (False, True):
            data = config()
            data["discovery"] = {"global_advisories": {"completed_through": "2026-11-20"}}
            before = deepcopy(data)
            responses = [[record()], [] if cve_failure else RuntimeError("page failed")]
            def failed_cve(_):
                raise RuntimeError("CVE source failed")
            with patch.object(discovery, "global_advisories", side_effect=responses):
                with self.assertRaises(RuntimeError):
                    discovery.refresh(data, NOW, is_published=failed_cve)
            self.assertEqual(data, before)

    def test_unpublished_cve_does_not_increment_count(self):
        data = config()
        with patch.object(discovery, "global_advisories", side_effect=[[record()], []]):
            discovery.refresh(data, NOW, is_published=lambda _: False)
        self.assertEqual(data["published_cves"]["entries"], [])
        self.assertEqual(len(data["published_advisories"]["entries"]), 1)


if __name__ == "__main__":
    unittest.main()
