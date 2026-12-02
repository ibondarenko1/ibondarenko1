import datetime as dt
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import discover_merged_prs as collector


NOW = dt.datetime(2026, 12, 2, 12, tzinfo=dt.timezone.utc)
START = dt.date(2026, 12, 1)
END = NOW.date()


def item(number, repository="example/project"):
    url = f"https://github.com/{repository}/pull/{number}"
    return {
        "html_url": url, "pull_request": {"html_url": url},
        "closed_at": "2026-12-02T10:00:00Z",
    }


def detail(number, repository="example/project"):
    return {
        "html_url": item(number, repository)["html_url"],
        "title": f"Contribution {number}",
        "base": {"repo": {"private": False, "full_name": repository}},
        "user": {"login": "ibondarenko1"},
        "merged": True,
        "merged_at": "2026-12-01T09:00:00Z",
    }


def search_result(items, *, total=None, incomplete=False):
    return {
        "total_count": len(items) if total is None else total,
        "incomplete_results": incomplete,
        "items": items,
    }


class FakeGitHub:
    def __init__(self, search, details=None, created_at="2026-12-01T00:00:00Z"):
        self.search = search
        self.details = details or {}
        self.created_at = created_at
        self.queries = []
        self.detail_requests = []

    def __call__(self, url):
        parsed = urlparse(url)
        if parsed.path == "/users/ibondarenko1":
            return {"login": "ibondarenko1", "created_at": self.created_at}
        if parsed.path == "/search/issues":
            parameters = parse_qs(parsed.query)
            query = parameters["q"][0]
            self.queries.append(parameters)
            if "is:public" not in query or "-user:ibondarenko1" not in query:
                raise AssertionError("Search must explicitly exclude private and personal repositories")
            start, end = query.split(" merged:", 1)[1].split("..")
            return self.search(start, end, int(parameters["page"][0]))
        self.detail_requests.append(parsed.path)
        return deepcopy(self.details[parsed.path])


class DiscoverMergedPRsTests(unittest.TestCase):
    def test_all_pages_are_read_and_merge_time_comes_from_pr_endpoint(self):
        candidates = [item(number) for number in range(1, 126)]
        details = {f"/repos/example/project/pulls/{number}": detail(number)
                   for number in range(1, 126)}

        def search(start, end, page):
            offset = (page - 1) * 100
            return search_result(candidates[offset:offset + 100], total=125)

        api = FakeGitHub(search, details)
        result = collector.collect({}, now=NOW, fetch=api)
        self.assertEqual(result["count"], 125)
        self.assertEqual(len(api.detail_requests), 125)
        self.assertEqual([query["page"] for query in api.queries], [["1"], ["2"]])
        self.assertTrue(all(entry["merged_at"] == "2026-12-01T09:00:00Z"
                            for entry in result["entries"]))
        self.assertEqual(result["verified_at"], "2026-12-02")
        self.assertIn("is:public", parse_qs(urlparse(result["url"]).query)["q"][0])

    def test_incomplete_search_splits_into_disjoint_complete_windows(self):
        windows = []

        def search(start, end, page):
            windows.append((start, end, page))
            if start != end:
                return search_result([item(99)], total=3, incomplete=True)
            return search_result([item(1 if start == "2026-12-01" else 2)])

        result = collector.complete_search(FakeGitHub(search), START, END)
        self.assertEqual([entry["html_url"] for entry in result],
                         [item(1)["html_url"], item(2)["html_url"]])
        self.assertEqual(windows, [
            ("2026-12-01", "2026-12-02", 1),
            ("2026-12-01", "2026-12-01", 1),
            ("2026-12-02", "2026-12-02", 1),
        ])

    def test_truncated_pages_are_not_treated_as_a_complete_count(self):
        def search(start, end, page):
            if start != end:
                return search_result([item(1)], total=2)
            return search_result([item(1 if start == "2026-12-01" else 2)])

        result = collector.complete_search(FakeGitHub(search), START, END)
        self.assertEqual(len(result), 2)

    def test_search_limit_is_partitioned_without_counting_total_count(self):
        def search(start, end, page):
            if start != end:
                return search_result([], total=1001)
            return search_result([item(1 if start == "2026-12-01" else 2)])

        result = collector.complete_search(FakeGitHub(search), START, END)
        self.assertEqual(len(result), 2)

    def test_persistent_partial_day_preserves_manifest_and_verified_date(self):
        api = FakeGitHub(
            lambda start, end, page: search_result([item(1)], incomplete=True),
            created_at="2026-12-02T00:00:00Z")
        original = '{"merged_prs":{"count":7,"verified_at":"2026-11-23","entries":[]}}\n'
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "profile_badges.json"
            path.write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(collector.IncompleteSearch, "2026-12-02"):
                collector.main(path, now=NOW, fetch=api)
            self.assertEqual(path.read_text(encoding="utf-8"), original)
        self.assertEqual(len(api.queries), collector.SINGLE_DAY_ATTEMPTS)

    def test_single_day_partial_response_is_retried(self):
        attempts = []

        def search(start, end, page):
            attempts.append(page)
            return search_result([item(1)], incomplete=len(attempts) == 1)

        result = collector.complete_search(FakeGitHub(search), END, END)
        self.assertEqual(result, [item(1)])
        self.assertEqual(len(attempts), 2)

    def test_duplicates_or_changed_totals_during_pagination_are_incomplete(self):
        for second in (search_result([item(2)], total=3),
                       search_result([item(3)], total=4)):
            with self.subTest(second=second), patch.object(collector, "PAGE_SIZE", 2):
                api = FakeGitHub(lambda start, end, page:
                                 search_result([item(1), item(2)], total=3)
                                 if page == 1 else second)
                with self.assertRaises(collector.IncompleteSearch):
                    collector.search_window(api, START, END)

    def test_duplicate_candidates_are_verified_once_and_curated_flag_is_preserved(self):
        previous = {"count": 99, "entries": [{
            "url": item(1)["html_url"], "title": "Old title",
            "workflow_experiment": True,
        }]}
        original = deepcopy(previous)

        def search(start, end, page):
            if start != end:
                return search_result([], incomplete=True)
            return search_result([item(1)])

        api = FakeGitHub(search, {"/repos/example/project/pulls/1": detail(1)})
        result = collector.collect(previous, now=NOW, fetch=api)
        self.assertEqual(result["count"], 1)
        self.assertEqual(len(api.detail_requests), 1)
        self.assertTrue(result["entries"][0]["workflow_experiment"])
        self.assertEqual(result["entries"][0]["title"], "Contribution 1")
        self.assertEqual(previous, original)

    def test_private_personal_foreign_author_and_unmerged_prs_are_excluded(self):
        candidates = [item(1, "ibondarenko1/profile"), item(2), item(3), item(4), item(5)]
        private, foreign, open_pr = detail(2), detail(3), detail(4)
        private["base"]["repo"]["private"] = True
        foreign["user"]["login"] = "someone-else"
        open_pr["merged"] = False
        api = FakeGitHub(lambda start, end, page: search_result(candidates), {
            "/repos/example/project/pulls/2": private,
            "/repos/example/project/pulls/3": foreign,
            "/repos/example/project/pulls/4": open_pr,
            "/repos/example/project/pulls/5": detail(5),
        })
        result = collector.collect({}, now=NOW, fetch=api)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["entries"][0]["url"], item(5)["html_url"])
        self.assertEqual(len(api.detail_requests), 4)
        self.assertFalse(result["entries"][0]["workflow_experiment"])

    def test_missing_public_or_merge_evidence_fails_without_writing(self):
        variants = []
        private_unknown = detail(1)
        del private_unknown["base"]["repo"]["private"]
        variants.append(private_unknown)
        missing_merge_time = detail(1)
        missing_merge_time["merged_at"] = None
        variants.append(missing_merge_time)
        missing_author = detail(1)
        missing_author["user"] = {}
        variants.append(missing_author)
        for incomplete in variants:
            api = FakeGitHub(lambda start, end, page: search_result([item(1)]), {
                "/repos/example/project/pulls/1": incomplete,
            })
            with self.subTest(incomplete=incomplete), \
                    patch.object(collector, "read", return_value={"merged_prs": {}}), \
                    patch.object(collector, "write") as write:
                with self.assertRaises(ValueError):
                    collector.main(now=NOW, fetch=api)
                write.assert_not_called()

    def test_success_updates_only_merged_pr_section(self):
        config = {"merged_prs": {"count": 0, "entries": []},
                  "published_cves": {"entries": [{"id": "CVE-2026-12345"}]},
                  "collection_status": {"cve_list": {"status": "ok"}}}
        api = FakeGitHub(lambda start, end, page: search_result([item(1)]), {
            "/repos/example/project/pulls/1": detail(1),
        })
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "profile_badges.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                collector.main(path, now=NOW, fetch=api)
            updated = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(updated.pop("merged_prs")["count"], 1)
        config.pop("merged_prs")
        self.assertEqual(updated, config)


if __name__ == "__main__":
    unittest.main()
