import pathlib
import io
import json
import sys
import unittest
import urllib.error
from copy import deepcopy
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import discover_advisories as discovery
import update_readme


def github_record():
    return {
        "ghsa_id": "GHSA-mr9f-g8qf-4w4j", "cve_id": "CVE-2026-118628",
        "state": "published", "published_at": "2026-11-13T02:52:27Z",
        "withdrawn_at": None,
        "html_url": "https://github.com/mlflow/mlflow/security/advisories/GHSA-mr9f-g8qf-4w4j",
        "summary": "SSRF through client-supplied artifact URIs.",
        "vulnerabilities": [{"package": {"name": "mlflow"}}],
        "credits_detailed": [{"user": {"login": "ibondarenko1"},
                              "type": "reporter", "state": "accepted"}],
    }


def opc_record():
    return {
        "document": {"distribution": {"tlp": {"label": "WHITE"}},
                     "tracking": {"status": "final", "initial_release_date": "2026-11-13T00:00:00Z"}},
        "product_tree": {"branches": [{"name": "OPC UA .NET Standard Stack"}]},
        "vulnerabilities": [{
            "ids": [{"system_name": "GCVE", "text": "GCVE-105-2026-011"}],
            "title": "Sessionless Call reads another session's result file.",
            "acknowledgments": [{"names": ["Ievgen Bondarenko"]}],
        }],
    }


OPC_PATH = "csaf/2026/011/gcve-105-2026-011.json"


class DiscoverAdvisoriesTests(unittest.TestCase):
    def test_unavailable_account_does_not_hide_a_later_accepted_credit(self):
        record = github_record()
        record["credits_detailed"].insert(0, {"type": "reporter", "user": None})
        entry = discovery.github_entry(record, "mlflow/mlflow")
        self.assertEqual(entry["credit"], "reporter")

    def test_mlflow_reporter_credit_is_preserved(self):
        entry = discovery.github_entry(github_record(), "mlflow/mlflow")
        self.assertEqual(entry["cve"], "CVE-2026-118628")
        self.assertEqual(entry["credit"], "reporter")

    def test_private_withdrawn_unaccepted_or_unrelated_credits_are_ignored(self):
        for field, value in (("state", "draft"), ("withdrawn_at", "2026-11-14T00:00:00Z")):
            record = github_record()
            record[field] = value
            self.assertIsNone(discovery.github_entry(record, "mlflow/mlflow"))
        for change in ({"state": "pending"}, {"type": "remediation_developer"},
                       {"user": {"login": "someone-else"}}):
            record = github_record()
            record["credits_detailed"][0].update(change)
            self.assertIsNone(discovery.github_entry(record, "mlflow/mlflow"))
        record = github_record()
        record["credits_detailed"] = []
        record["description"] = "Ievgen Bondarenko is mentioned here."
        self.assertIsNone(discovery.github_entry(record, "mlflow/mlflow"))

    def test_published_list_follows_cursor_pagination_with_workflow_quota(self):
        prefix = "https://api.github.com/repos/mlflow/mlflow/security-advisories"
        next_url = prefix + "?after=cursor&state=published"
        record = github_record()
        record["private_fork"] = {"name": "private-collaboration"}
        responses = [b'{"id":136202695,"full_name":"mlflow/mlflow","private":false}',
                     (json.dumps([record]).encode(), {"Link": '<' + next_url + '>; rel="next"'}),
                     (b'[]', {})]
        with patch.object(discovery, "get", side_effect=responses) as fetch:
            self.assertEqual(list(discovery.github_advisories("mlflow/mlflow")), [github_record()])
        self.assertTrue(all(call.kwargs["authenticated"] is True for call in fetch.call_args_list))

    def test_private_repository_and_unpublished_page_are_rejected(self):
        with patch.object(discovery, "get", return_value=b'{"full_name":"mlflow/mlflow","private":true}') as fetch:
            with self.assertRaisesRegex(ValueError, "public repository"):
                list(discovery.github_advisories("mlflow/mlflow"))
        self.assertEqual(fetch.call_count, 1)
        record = github_record()
        record["state"] = "draft"
        with patch.object(discovery, "get", side_effect=[
                b'{"id":136202695,"full_name":"mlflow/mlflow","private":false}', (json.dumps([record]).encode(), {})]):
            with self.assertRaisesRegex(ValueError, "unpublished"):
                list(discovery.github_advisories("mlflow/mlflow"))

    def test_pagination_cannot_remove_published_filter_or_change_host(self):
        for next_url in (
                "https://api.github.com/repos/mlflow/mlflow/security-advisories?after=cursor",
                "https://api.github.com/repos/mlflow/mlflow/security-advisories?state=draft",
                "https://example.com/repos/mlflow/mlflow/security-advisories?state=published"):
            with patch.object(discovery, "get", side_effect=[
                    b'{"id":136202695,"full_name":"mlflow/mlflow","private":false}',
                    (b'[]', {"Link": '<' + next_url + '>; rel="next"'})]) as fetch:
                with self.assertRaisesRegex(ValueError, "pagination URL"):
                    list(discovery.github_advisories("mlflow/mlflow"))
            self.assertEqual(fetch.call_count, 2)

    def test_permission_denial_can_retry_public_endpoint_anonymously(self):
        error = urllib.error.HTTPError("https://api.github.com/example", 403, "Forbidden", {},
                    io.BytesIO(b'{"message":"Resource not accessible by integration"}'))
        with patch.object(discovery, "get", side_effect=[error, (b'[]', {})]) as fetch:
            self.assertEqual(discovery.public_advisory_page("https://api.github.com/example"), (b'[]', {}))
        self.assertEqual([call.kwargs["authenticated"] for call in fetch.call_args_list], [True, False])

    def test_rate_limit_is_not_hidden_by_anonymous_retry(self):
        for headers, message in (({"X-RateLimit-Remaining": "0"}, "API rate limit exceeded"),
                                 ({}, "You have exceeded a secondary rate limit")):
            error = urllib.error.HTTPError("https://api.github.com/example", 403, "Forbidden", headers,
                        io.BytesIO(json.dumps({"message": message}).encode()))
            with patch.object(discovery, "get", side_effect=error) as fetch:
                with self.assertRaises(urllib.error.HTTPError):
                    discovery.public_advisory_page("https://api.github.com/example")
            self.assertEqual(fetch.call_count, 1)

    def test_opc_tree_uses_authenticated_quota_and_raw_document_is_anonymous(self):
        replies = [b'{"id":123,"full_name":"OPCFoundation/OPC-SecurityAdvisories","private":false}',
                   json.dumps({"truncated": False, "tree": [{"type": "blob", "path": OPC_PATH}]}).encode(),
                   json.dumps(opc_record()).encode()]
        with patch.object(discovery, "get", side_effect=replies) as fetch:
            entries = list(discovery.discover_opc())
        self.assertEqual(len(entries), 1)
        self.assertEqual([call.kwargs["authenticated"] for call in fetch.call_args_list], [True, True, False])

    def test_numeric_canonical_pagination_matches_validated_public_repository(self):
        # Real vLLM Link header shape returned by GitHub on 2026-12-02.
        next_url = ("https://api.github.com/repositories/599547518/security-advisories"
                    "?state=published&sort=updated&direction=desc&per_page=100"
                    "&after=Y3Vyc29yOnYyOpK0MjAyNi0wMi0wMlQxNDo1ODo1M1rOAAaemQ%3D%3D")
        replies = [b'{"id":599547518,"full_name":"vllm-project/vllm","private":false}',
                   (b'[]', {"Link": '<' + next_url + '>; rel="next"'}), (b'[]', {})]
        with patch.object(discovery, "get", side_effect=replies) as fetch:
            self.assertEqual(list(discovery.github_advisories("vllm-project/vllm")), [])
        self.assertEqual(fetch.call_args_list[-1].args[0], next_url)
        wrong = next_url.replace("599547518", "599547519")
        replies = [b'{"id":599547518,"full_name":"vllm-project/vllm","private":false}',
                   (b'[]', {"Link": '<' + wrong + '>; rel="next"'})]
        with patch.object(discovery, "get", side_effect=replies) as fetch:
            with self.assertRaisesRegex(ValueError, "pagination URL"):
                list(discovery.github_advisories("vllm-project/vllm"))
        self.assertEqual(fetch.call_count, 2)

    def test_opc_gcve_requires_final_public_direct_credit(self):
        self.assertEqual(discovery.opc_entries(opc_record(), OPC_PATH)[0]["id"], "GCVE-105-2026-011")
        record = opc_record()
        record["document"]["tracking"]["status"] = "draft"
        self.assertEqual(discovery.opc_entries(record, OPC_PATH), [])
        record = opc_record()
        record["document"]["distribution"]["tlp"]["label"] = "AMBER"
        self.assertEqual(discovery.opc_entries(record, OPC_PATH), [])
        record = opc_record()
        record["vulnerabilities"][0]["acknowledgments"][0]["names"] = ["Someone Else"]
        self.assertEqual(discovery.opc_entries(record, OPC_PATH), [])

    def test_merge_is_idempotent_and_gcve_does_not_inflate_cve_count(self):
        config = {"published_cves": {"entries": []}}
        ghsa = discovery.github_entry(github_record(), "mlflow/mlflow")
        gcve = discovery.opc_entries(opc_record(), OPC_PATH)[0]
        discovery.merge_entries(config, [ghsa, gcve], lambda _: True)
        expected = deepcopy(config)
        discovery.merge_entries(config, [ghsa, gcve], lambda _: True)
        self.assertEqual(config, expected)
        self.assertEqual([item["id"] for item in config["published_cves"]["entries"]], ["CVE-2026-118628"])
        self.assertEqual([item["id"] for item in config["published_advisories"]["entries"]], ["GCVE-105-2026-011"])
        self.assertIn("GCVE-105-2026-011", update_readme.build_advisory_list(config))

    def test_reserved_cve_stays_out_of_count_then_promotes_once(self):
        config = {"published_cves": {"entries": []}}
        ghsa = discovery.github_entry(github_record(), "mlflow/mlflow")
        discovery.merge_entries(config, [ghsa], lambda _: False)
        self.assertEqual(config["published_cves"]["entries"], [])
        self.assertEqual(len(config["published_advisories"]["entries"]), 1)
        discovery.merge_entries(config, [ghsa], lambda _: True)
        self.assertEqual(len(config["published_cves"]["entries"]), 1)
        self.assertEqual(config["published_advisories"]["entries"], [])

    def test_existing_editorial_cve_metadata_is_not_overwritten(self):
        entry = {"id": "CVE-2026-118628", "source": "https://example.test/reviewed",
                 "product": "MLflow", "summary": "Reviewed description."}
        config = {"published_cves": {"entries": [entry.copy()]}}
        ghsa = discovery.github_entry(github_record(), "mlflow/mlflow")
        discovery.merge_entries(config, [ghsa], lambda _: True)
        self.assertEqual(config["published_cves"]["entries"], [entry])


if __name__ == "__main__":
    unittest.main()
