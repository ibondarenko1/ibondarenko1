import datetime as dt
import io
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import discover_cves


def record(cve_id="CVE-2026-12345", state="PUBLISHED", credit_type="finder", name="Ievgen Bondarenko"):
    return {
        "cveMetadata": {"cveId": cve_id, "state": state},
        "containers": {"cna": {"credits": [{"type": credit_type, "value": name}]}},
    }


def archive(*records):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as output:
        for item in records:
            cve_id = item["cveMetadata"]["cveId"]
            output.writestr("deltaCves/" + cve_id + ".json", json.dumps(item))
    return stream.getvalue()


class DiscoverCvesTests(unittest.TestCase):
    def test_exact_github_credit_in_public_cna_records(self):
        for role, login in (("reporter", "ibondarenko1"), ("finder", "@IBondarenko1")):
            item = record(credit_type=role, name=login)
            self.assertEqual(discover_cves.credit_role(item), role)
        for other in ("ibondarenko10", "via ibondarenko1", "ibondarenko1@example.com"):
            self.assertIsNone(discover_cves.credit_role(record(name=other)))
        self.assertFalse(discover_cves.credited(record(name="ibondarenko1", state="REJECTED")))
        self.assertFalse(discover_cves.credited(record(name="ibondarenko1", credit_type="other")))

    def test_credited_requires_published_structured_finder_or_reporter_credit(self):
        self.assertTrue(discover_cves.credited(record()))
        self.assertFalse(discover_cves.credited(record(state="REJECTED")))
        self.assertTrue(discover_cves.credited(record(credit_type="reporter")))
        self.assertFalse(discover_cves.credited(record(credit_type="coordinator")))
        self.assertFalse(discover_cves.credited(record(name="Someone Else")))

    def test_cisa_sentence_and_adp_credit_are_structured_and_exact(self):
        self.assertTrue(discover_cves.credited(record(
            name="Ievgen Bondarenko reported this vulnerability to CISA.")))
        self.assertTrue(discover_cves.credited(record(name="ievgen bondarenko")))
        self.assertFalse(discover_cves.credited(record(
            name="Someone Else, citing Ievgen Bondarenko")))
        item = record()
        item["containers"]["adp"] = [item["containers"].pop("cna")]
        self.assertTrue(discover_cves.credited(item))

    def test_checkpoint_backfills_more_than_three_days(self):
        now = dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc)
        config = {"discovery": {"cve_list": {"completed_through": "2026-11-10"}}}
        self.assertEqual(discover_cves.discovery_start(config, now), dt.date(2026, 11, 9))

    def test_absent_current_day_archive_does_not_block_complete_previous_day(self):
        releases = [{"tag_name": "daily", "published_at": "2026-12-02T00:30:00Z",
                     "assets": [{"name": "2026-12-01_delta_CVEs_at_end_of_day.zip"}]}]
        selected = discover_cves.latest_delta_assets(
            releases, dt.date(2026, 12, 1), dt.date(2026, 12, 2), optional_end=True)
        self.assertEqual(len(selected), 1)

    def test_rejected_existing_cve_is_removed_and_vendor_credit_is_retained(self):
        entries = [{"id": "CVE-2026-12345", "source": "https://example.test/vendor"},
                   {"id": "CVE-2026-12346", "source": "https://example.test/rejected"}]
        published = record()
        published["containers"]["cna"]["credits"] = []
        rejected = record(cve_id="CVE-2026-12346", state="REJECTED")
        records = {"CVE-2026-12345": published, "CVE-2026-12346": rejected}
        with patch.object(discover_cves, "cve_record", side_effect=records.__getitem__):
            self.assertEqual(discover_cves.reconcile_publication(entries), entries[:1])

    def test_intraday_archive_cannot_mark_a_past_day_complete(self):
        assets = [{"name": name} for name in (
            "2026-11-29_delta_CVEs_at_end_of_day.zip",
            "2026-11-30_delta_CVEs_at_2300Z.zip",
            "2026-12-01_delta_CVEs_at_end_of_day.zip")]
        with self.assertRaisesRegex(RuntimeError, "2026-11-30"):
            discover_cves.completed_through(assets, dt.date(2026, 11, 29), dt.date(2026, 12, 2))

    def test_download_failure_does_not_advance_checkpoint_or_change_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "registry.json"
            original = json.dumps({"published_cves": {"entries": []},
                                   "discovery": {"cve_list": {"completed_through": "2026-11-10"}}})
            path.write_text(original)
            with patch.object(discover_cves, "MANIFEST", str(path)), \
                    patch.object(discover_cves, "discover_delta_assets", return_value=[{
                        "name": "2026-11-10_delta_CVEs_at_end_of_day.zip",
                        "browser_download_url": "https://example.test/delta.zip"}]), \
                    patch.object(discover_cves, "completed_through", return_value=dt.date(2026, 11, 10)), \
                    patch.object(discover_cves, "get", side_effect=RuntimeError("unavailable")):
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    discover_cves.main()
            self.assertEqual(path.read_text(), original)

    def test_latest_delta_asset_is_selected_for_every_day(self):
        releases = []
        fixtures = (
            ("2026-10-20T01:00:00Z", "2026-10-20_delta_CVEs_at_0100Z.zip"),
            ("2026-10-21T00:30:00Z", "2026-10-20_delta_CVEs_at_end_of_day.zip"),
            ("2026-10-21T12:00:00Z", "2026-10-21_delta_CVEs_at_1200Z.zip"),
        )
        for stamp, asset_name in fixtures:
            day = asset_name[:10]
            hour = stamp[11:13]
            releases.append(
                {
                    "tag_name": "cve_" + day + "_" + hour + "00Z",
                    "published_at": stamp,
                    "assets": [
                        {
                            "name": asset_name,
                            "browser_download_url": "https://example.test/" + stamp,
                        }
                    ],
                }
            )
        selected = discover_cves.latest_delta_assets(
            releases, dt.date(2026, 10, 20), dt.date(2026, 10, 21)
        )
        self.assertEqual([item["name"] for item in selected], [
            "2026-10-20_delta_CVEs_at_end_of_day.zip",
            "2026-10-21_delta_CVEs_at_1200Z.zip",
        ])

    def test_missing_day_fails_instead_of_silently_skipping_records(self):
        releases = [
            {
                "tag_name": "cve_2026-10-21_1200Z",
                "published_at": "2026-10-21T12:00:00Z",
                "assets": [
                    {
                        "name": "2026-10-21_delta_CVEs_at_1200Z.zip",
                        "browser_download_url": "https://example.test/delta.zip",
                    }
                ],
            }
        ]
        with self.assertRaisesRegex(RuntimeError, "2026-10-20"):
            discover_cves.latest_delta_assets(
                releases, dt.date(2026, 10, 20), dt.date(2026, 10, 21)
            )

    def test_archive_record_and_metadata_ids_must_match(self):
        payload = archive(record())
        [(cve_id, raw)] = list(discover_cves.archive_records(payload))
        self.assertEqual(cve_id, "CVE-2026-12345")
        self.assertEqual(discover_cves.inspect_record(cve_id, raw)["id"], cve_id)
        mismatched = json.dumps(record(cve_id="CVE-2026-99999")).encode()
        with self.assertRaisesRegex(ValueError, "Record ID mismatch"):
            discover_cves.inspect_record("CVE-2026-12345", mismatched)

    def test_unexpected_archive_member_is_rejected(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as output:
            output.writestr("unexpected.txt", "not a CVE record")
        with self.assertRaisesRegex(ValueError, "Unexpected CVE delta archive member"):
            list(discover_cves.archive_records(stream.getvalue()))


if __name__ == "__main__":
    unittest.main()
