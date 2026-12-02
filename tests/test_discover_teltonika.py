import json
import sys
import unittest
import urllib.parse
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import discover_teltonika as teltonika


APP = "675bbcef-18d8-41f5-800e-131ec9e08762"
GRID = "215efb9e-eb98-4112-bc1b-70ad04b5997b"


def bootstrap():
    return {"accessTokensUrl": teltonika.TOKENS, "siteFeaturesConfigs": {
        "elementorySupportWixCodeSdk": {
            "baseUrl": teltonika.DISPATCHER, "gridAppId": GRID,
            "viewMode": "site", "siteRevision": 6718,
        },
        "platform": {"bootstrapData": {"wixCodeBootstrapData": {
            "wixCodeAppDefinitionId": APP,
        }}},
    }}


def page_html(model=None):
    return ('<html><script id="wix-viewer-model" type="application/json">'
            + json.dumps(model or bootstrap()) + "</script></html>").encode()


def report(cve="CVE-2026-79702", credit="Ievgen Bondarenko", row="row-1"):
    return {"_id": row, "id": cve, "creditsTo": credit,
            "title": "Information disclosure to lower privilege user",
            "productType": "Gateways, Routers",
            "description": "Public description"}


def response(items, current=0, total=None, page_size=100):
    total = len(items) if total is None else total
    return {"result": {
        "items": items, "length": len(items), "currentPage": current,
        "pageSize": page_size, "totalCount": total,
        "totalPages": (total + page_size - 1) // page_size,
        "query": {"provider": {"environment": "LIVE"},
                  "collectionName": "SecurityReports"},
    }}


class PublicSource:
    def __init__(self, responses, model=None):
        self.responses = responses
        self.model = model
        self.requested_pages = []
        self.assertions = unittest.TestCase()

    def __call__(self, url, headers=None):
        if url == teltonika.CENTRE:
            self.assertions.assertIsNone(headers)
            return page_html(self.model)
        if url == teltonika.TOKENS:
            self.assertions.assertIsNone(headers)
            return json.dumps({"apps": {APP: {"instance": "anonymous-public-instance"}}}).encode()
        parsed = urllib.parse.urlsplit(url)
        self.assertions.assertEqual(
            teltonika.ORIGIN + parsed.path, teltonika.DISPATCHER + teltonika.REPORTS_METHOD)
        query = urllib.parse.parse_qs(parsed.query)
        self.assertions.assertEqual(query["viewMode"], ["site"])
        self.assertions.assertEqual(query["gridAppId"], [GRID])
        self.assertions.assertEqual(query["tags"], ["SecurityReports"])
        args = json.loads(query["serializedArgs"][0])[0]
        self.assertions.assertEqual(args["search"], "")
        self.assertions.assertEqual(args["languageCode"], "en")
        self.assertions.assertEqual(headers["Authorization"], "anonymous-public-instance")
        self.assertions.assertEqual(headers["x-wix-site-revision"], "6718")
        self.requested_pages.append(args["page"])
        return json.dumps(self.responses[args["page"] - 1]).encode()


class TeltonikaTests(unittest.TestCase):
    def test_explicit_vendor_credit_uses_canonical_public_link(self):
        entry = teltonika.report_entry(report())
        self.assertEqual(entry["id"], "CVE-2026-79702")
        self.assertEqual(entry["source"], teltonika.CENTRE + "?report=CVE-2026-79702")
        self.assertEqual(entry["credit_source"], entry["source"])
        # The field acknowledges the researcher without assigning an unstated role.
        self.assertEqual(entry["credit"], "acknowledged")
        self.assertNotIn("description", entry)
        self.assertNotIn("_owner", entry)

    def test_public_name_and_account_variants(self):
        for credit in ("Ievgen (Jack) Bondarenko", "<p>Ievgen&nbsp;Bondarenko</p>",
                       "@ibondarenko1", "Ievgen Bondarenko and Another Researcher"):
            with self.subTest(credit=credit):
                self.assertIsNotNone(teltonika.report_entry(report(credit=credit)))

    def test_other_researcher_or_unrelated_description_does_not_count(self):
        for credit in ("Another Researcher", "notibondarenko1", "Ievgen Bondarenkov", ""):
            item = report(credit=credit)
            item["description"] = "Ievgen Bondarenko @ibondarenko1"
            item["title"] = "Ievgen Bondarenko"
            with self.subTest(credit=credit):
                self.assertIsNone(teltonika.report_entry(item))

    def test_non_cve_report_is_not_counted_as_cve(self):
        self.assertIsNone(teltonika.report_entry(report(cve="-")))
        self.assertIsNone(teltonika.report_entry(report(cve="GHSA-9q6f-h4vw-8cr9")))

    def test_complete_pagination_and_unique_cve_verification(self):
        source = PublicSource([
            response([report(), report(row="row-2")], total=3, page_size=2),
            response([report("CVE-2026-12345", "Another Researcher", "row-3")],
                     current=1, total=3, page_size=2),
        ])
        published = Mock(return_value=True)
        with patch.object(teltonika, "PAGE_SIZE", 2):
            entries = teltonika.discover_teltonika(is_published=published, fetch=source)
        self.assertEqual(source.requested_pages, [1, 2])
        self.assertEqual(len(entries), 1)
        published.assert_called_once_with("CVE-2026-79702")

    def test_vendor_credit_requires_official_cve_publication(self):
        for state in ("RESERVED", "REJECTED", "DRAFT"):
            with self.subTest(state=state):
                source = PublicSource([response([report()])])
                self.assertEqual(teltonika.discover_teltonika(
                    is_published=lambda _: state == "PUBLISHED", fetch=source), [])

    def test_official_cve_source_failure_is_not_zero_results(self):
        source = PublicSource([response([report()])])
        with self.assertRaisesRegex(RuntimeError, "CVE source unavailable"):
            teltonika.discover_teltonika(
                is_published=Mock(side_effect=RuntimeError("CVE source unavailable")),
                fetch=source)

    def test_preview_or_altered_origin_bootstrap_is_rejected(self):
        mutations = (
            lambda model: model["siteFeaturesConfigs"]["elementorySupportWixCodeSdk"].update(viewMode="preview"),
            lambda model: model.update(accessTokensUrl="https://example.invalid/tokens"),
            lambda model: model["siteFeaturesConfigs"]["elementorySupportWixCodeSdk"].update(baseUrl="https://example.invalid"),
        )
        for mutate in mutations:
            model = bootstrap()
            mutate(model)
            with self.subTest(model=model), self.assertRaises(teltonika.SourceError):
                teltonika.parse_bootstrap(page_html(model))

    def test_private_or_draft_collection_is_rejected(self):
        for environment in ("PREVIEW", "SANDBOX", "DRAFT", "PRIVATE"):
            payload = response([report()])
            payload["result"]["query"]["provider"]["environment"] = environment
            with self.subTest(environment=environment), self.assertRaises(teltonika.SourceError):
                teltonika.public_reports(PublicSource([payload]))

    def test_missing_bootstrap_is_an_explicit_error(self):
        with self.assertRaisesRegex(teltonika.SourceError, "bootstrap"):
            teltonika.parse_bootstrap(b"<html>temporarily unavailable</html>")

    def test_missing_anonymous_instance_is_an_explicit_error(self):
        def fetch(url, headers=None):
            return page_html() if url == teltonika.CENTRE else b"{}"
        with self.assertRaisesRegex(teltonika.SourceError, "anonymous public instance"):
            teltonika.public_reports(fetch)

    def test_empty_error_or_changed_responses_fail_closed(self):
        invalid = [response([]), {"exception": True, "result": {}},
                   {"result": {"items": []}}, {"result": []}]
        changed_credit = response([report()])
        del changed_credit["result"]["items"][0]["creditsTo"]
        invalid.append(changed_credit)
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(teltonika.SourceError):
                teltonika.public_reports(PublicSource([payload]))

    def test_repeated_rows_or_changed_page_totals_fail(self):
        first = response([report(), report(row="row-2")], total=3, page_size=2)
        repeated = response([report()], current=1, total=3, page_size=2)
        changed = response([report(row="row-3")], current=1, total=4, page_size=2)
        for last in (repeated, changed):
            with self.subTest(last=last), patch.object(teltonika, "PAGE_SIZE", 2):
                with self.assertRaises(teltonika.SourceError):
                    teltonika.public_reports(PublicSource([first, last]))

    def test_incomplete_collection_fails(self):
        payload = response([report()], total=2)
        with self.assertRaisesRegex(teltonika.SourceError, "incomplete"):
            teltonika.public_reports(PublicSource([payload]))

    def test_merge_preserves_editorial_fields_and_deduplicates(self):
        entry = teltonika.report_entry(report())
        curated = {"id": entry["id"], "source": entry["source"],
                   "product": "Teltonika Networks RutOS", "summary": "Fix included in RutOS 7.27."}
        config = {"published_cves": {"entries": [curated]},
                  "published_advisories": {"entries": []}}
        self.assertEqual(teltonika.merge_registry(config, [entry, entry]), 0)
        self.assertEqual(curated["product"], "Teltonika Networks RutOS")
        self.assertEqual(curated["summary"], "Fix included in RutOS 7.27.")
        self.assertEqual(curated["credit_source"], entry["source"])
        self.assertEqual(config["published_advisories"]["entries"], [])
        snapshot = deepcopy(config)
        teltonika.merge_registry(config, [entry])
        self.assertEqual(config, snapshot)

    def test_new_cve_is_added_once_only_to_cve_registry(self):
        config = {"published_cves": {"entries": []},
                  "published_advisories": {"entries": []}}
        entry = teltonika.report_entry(report())
        self.assertEqual(teltonika.merge_registry(config, [entry, entry]), 1)
        self.assertEqual(config["published_cves"]["entries"], [entry])
        self.assertEqual(config["published_advisories"]["entries"], [])

    def test_disappearing_credit_does_not_silently_succeed(self):
        config = {"published_cves": {"entries": [teltonika.report_entry(report())]}}
        original = deepcopy(config)
        with self.assertRaisesRegex(teltonika.SourceError, "could not be reverified"):
            teltonika.merge_registry(config, [])
        self.assertEqual(config, original)

    def test_main_does_not_write_after_source_failure(self):
        config = {"published_cves": {"entries": []}}
        with patch.object(teltonika, "read", return_value=config), \
                patch.object(teltonika, "write") as write, \
                patch.object(teltonika, "discover_teltonika", side_effect=teltonika.SourceError("offline")):
            with self.assertRaises(teltonika.SourceError):
                teltonika.main()
            write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
