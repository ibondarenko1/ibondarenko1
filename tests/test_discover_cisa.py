from copy import deepcopy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import discover_cisa


NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
REVISION = "a" * 40
PATH = "csaf_files/OT/white/2026/icsa-26-335-01.json"


def document():
    return {"document": {
        "title": "WAGO OS Linux",
        "publisher": {"name": "CISA", "namespace": "https://www.cisa.gov/"},
        "acknowledgments": [{"names": ["Ievgen Bondarenko"],
                             "summary": "reported these vulnerabilities to CISA"}],
        "distribution": {"tlp": {"label": "WHITE"}},
        "tracking": {"status": "final", "id": "ICSA-26-335-01",
                     "initial_release_date": "2026-12-01T06:00:00.000000Z"},
        "references": [{"category": "self", "url":
                        "https://www.cisa.gov/news-events/ics-advisories/icsa-26-335-01"}],
    }}


def archive(records):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as handle:
        for path, data in records:
            body = json.dumps(data).encode()
            info = tarfile.TarInfo("CSAF-" + REVISION + "/" + path)
            info.size = len(body)
            handle.addfile(info, io.BytesIO(body))
    return output.getvalue()


class CisaDiscoveryTests(unittest.TestCase):
    def test_explicit_public_credit_has_canonical_source(self):
        entry = discover_cisa.cisa_entry(document(), PATH, NOW)
        self.assertEqual(entry["advisory"], "ICSA-26-335-01")
        self.assertEqual(entry["product"], "WAGO OS Linux")
        self.assertEqual(entry["published_at"], "2026-12-01")
        self.assertTrue(entry["url"].endswith("icsa-26-335-01"))

    def test_name_in_description_or_organization_does_not_count(self):
        data = document()
        data["document"]["acknowledgments"] = [
            {"names": ["Other Researcher"], "organization": "Ievgen Bondarenko"}]
        data["document"]["notes"] = [{"text": "Ievgen Bondarenko"}]
        self.assertIsNone(discover_cisa.cisa_entry(data, PATH, NOW))

    def test_private_draft_future_and_other_publisher_do_not_count(self):
        variants = [
            ("distribution", {"tlp": {"label": "AMBER"}}),
            ("publisher", {"name": "Vendor", "namespace": "https://vendor.example/"}),
            ("tracking", {"status": "draft", "id": "ICSA-26-335-01"}),
            ("tracking", {"status": "final", "id": "ICSA-26-335-01",
                          "initial_release_date": "2027-01-01T00:00:00Z"}),
        ]
        for field, value in variants:
            with self.subTest(field=field, value=value):
                data = document()
                data["document"][field] = value
                self.assertIsNone(discover_cisa.cisa_entry(data, PATH, NOW))

    def test_vulnerability_level_credit_and_jack_alias(self):
        data = document()
        data["document"].pop("acknowledgments")
        data["vulnerabilities"] = [{"acknowledgments": [
            {"names": ["Ievgen (Jack) Bondarenko"]}]}]
        self.assertIsNotNone(discover_cisa.cisa_entry(data, PATH, NOW))

    def test_identity_must_match_entire_name(self):
        data = document()
        data["document"]["acknowledgments"][0]["names"] = ["Not Ievgen Bondarenko"]
        self.assertIsNone(discover_cisa.cisa_entry(data, PATH, NOW))

    def test_path_and_source_must_match_advisory(self):
        with self.assertRaisesRegex(ValueError, "ID/path mismatch"):
            discover_cisa.cisa_entry(document(), PATH.replace("335", "334"), NOW)
        data = document()
        data["document"]["references"][0]["url"] = "https://example.com/icsa-26-335-01"
        with self.assertRaisesRegex(ValueError, "canonical public"):
            discover_cisa.cisa_entry(data, PATH, NOW)

    def test_complete_snapshot_includes_old_records_and_ignores_private_paths(self):
        old = document()
        old["document"]["tracking"].update({"id": "ICSA-20-001-01",
                                           "initial_release_date": "2020-01-01T00:00:00Z"})
        old["document"]["references"][0]["url"] = (
            "https://www.cisa.gov/news-events/ics-advisories/icsa-20-001-01")
        body = archive([(PATH, document()),
                        ("csaf_files/OT/white/2020/icsa-20-001-01.json", old),
                        (PATH.replace("white", "amber"), document())])
        entries, scanned = discover_cisa.archive_entries(body, REVISION, NOW)
        self.assertEqual(scanned, 2)
        self.assertEqual(len(entries), 2)
        self.assertIn("/blob/" + REVISION + "/", entries[0]["credit_source"])

    def test_empty_snapshot_and_duplicate_paths_fail(self):
        with self.assertRaisesRegex(RuntimeError, "no public ICS"):
            discover_cisa.archive_entries(archive([]), REVISION, NOW)
        with self.assertRaisesRegex(ValueError, "Duplicate CISA snapshot"):
            discover_cisa.archive_entries(archive([(PATH, document()), (PATH, document())]),
                                          REVISION, NOW)

    def test_full_snapshot_is_pinned_and_uses_public_api_quota(self):
        reference = {"ref": "refs/heads/develop",
                     "object": {"type": "commit", "sha": REVISION}}
        with patch.object(discover_cisa, "get", side_effect=[
                json.dumps(reference).encode(), archive([(PATH, document())])]) as fetch:
            entries, evidence = discover_cisa.discover_cisa(NOW)
        self.assertEqual(len(entries), 1)
        self.assertEqual(evidence["source_revision"], REVISION)
        self.assertEqual(fetch.call_args_list[1].args[0],
                         "https://codeload.github.com/cisagov/CSAF/tar.gz/" + REVISION)
        self.assertTrue(fetch.call_args_list[0].kwargs["authenticated"])
        self.assertFalse(fetch.call_args_list[1].kwargs["authenticated"])

    def test_disappearing_credit_cannot_overwrite_previous_complete_result(self):
        config = {"cisa_ics": {"entries": [{"advisory": "ICSA-26-272-01"}],
                               "verified_at": "2026-11-23"}}
        before = deepcopy(config)
        with self.assertRaisesRegex(RuntimeError, "Previously verified"):
            discover_cisa.merge_registry(config, [], {"source_revision": REVISION}, NOW)
        self.assertEqual(config, before)

    def test_success_records_verification_only_after_complete_scan(self):
        config = {"cisa_ics": {"entries": []}}
        entries = [discover_cisa.cisa_entry(document(), PATH, NOW)]
        discover_cisa.merge_registry(config, entries, {"source_revision": REVISION}, NOW)
        self.assertEqual(config["cisa_ics"]["verified_at"], "2026-12-02")
        self.assertEqual(config["cisa_ics"]["entries"], entries)


if __name__ == "__main__":
    unittest.main()
