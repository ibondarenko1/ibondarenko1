#!/usr/bin/env python3
"""Collect fully verified public merged contributions from the GitHub API."""
import datetime as dt
import json
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

from discover_cves import MANIFEST, get
from profile_store import read, write

AUTHOR = "ibondarenko1"
QUERY = f"is:pr author:{AUTHOR} is:merged -user:{AUTHOR} is:public"
QUERY_URL = "https://github.com/search?" + urlencode({
    "q": QUERY, "type": "pullrequests",
})
API = "https://api.github.com"
PAGE_SIZE = 100
SEARCH_LIMIT = 1000
SINGLE_DAY_ATTEMPTS = 3
PR_URL = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/([1-9][0-9]*)"
)


class IncompleteSearch(RuntimeError):
    """The search response cannot establish a complete set of candidates."""


def fetch_json(url):
    return json.loads(get(url))


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Missing GitHub timestamp")
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc)


def pr_identity(url):
    if not isinstance(url, str):
        raise ValueError("Missing public pull request URL")
    match = PR_URL.fullmatch(url)
    if not match:
        raise ValueError("Invalid public pull request URL")
    owner, name, number = match.groups()
    return owner, name, int(number)


def search_page(fetch, start, end, page):
    query = QUERY + f" merged:{start.isoformat()}..{end.isoformat()}"
    response = fetch(API + "/search/issues?" + urlencode({
        "q": query, "sort": "created", "order": "asc",
        "per_page": PAGE_SIZE, "page": page,
    }))
    if not isinstance(response, dict):
        raise ValueError("Unexpected GitHub search response")
    total = response.get("total_count")
    items = response.get("items")
    if type(total) is not int or total < 0 or not isinstance(items, list):
        raise ValueError("Invalid GitHub search count or items")
    if response.get("incomplete_results") is not False:
        raise IncompleteSearch("GitHub reported incomplete search results")
    if total > SEARCH_LIMIT:
        raise IncompleteSearch("GitHub search exceeds the 1,000-result limit")
    return total, items


def search_window(fetch, start, end):
    """Read every page, requiring the distinct records to match the total."""
    total, batch = search_page(fetch, start, end, 1)
    items = {}
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    for page in range(1, pages + 1):
        if page > 1:
            current_total, batch = search_page(fetch, start, end, page)
            if current_total != total:
                raise IncompleteSearch("GitHub search changed during pagination")
        expected = min(PAGE_SIZE, max(0, total - (page - 1) * PAGE_SIZE))
        if len(batch) != expected:
            raise IncompleteSearch("GitHub returned a truncated search page")
        for item in batch:
            if not isinstance(item, dict) or not isinstance(item.get("pull_request"), dict):
                raise ValueError("Search returned a record that is not a pull request")
            identity = pr_identity(item.get("html_url"))
            key = (identity[0].lower(), identity[1].lower(), identity[2])
            items[key] = item
    if len(items) != total:
        raise IncompleteSearch("GitHub returned duplicate or missing search records")
    return list(items.values())


def complete_search(fetch, start, end):
    """Split partial windows; a persistently partial single day fails closed."""
    try:
        return search_window(fetch, start, end)
    except IncompleteSearch as error:
        if start == end:
            for _ in range(SINGLE_DAY_ATTEMPTS - 1):
                try:
                    return search_window(fetch, start, end)
                except IncompleteSearch:
                    pass
            raise IncompleteSearch(
                "No complete merged-PR search for " + start.isoformat()
            ) from error
    middle = start + (end - start) // 2
    return (complete_search(fetch, start, middle)
            + complete_search(fetch, middle + dt.timedelta(days=1), end))


def verify_pull_request(fetch, item, previous):
    """Use PR data, never the search issue's closed_at, as merge evidence."""
    owner, name, number = pr_identity(item.get("html_url"))
    if owner.lower() == AUTHOR:
        return None
    # Construct the endpoint from a validated public URL. Do not follow URLs
    # embedded in an API payload to a private or non-GitHub service.
    detail = fetch(f"{API}/repos/{owner}/{name}/pulls/{number}")
    if not isinstance(detail, dict):
        raise ValueError("Unexpected GitHub pull request response")
    repo = detail.get("base", {}).get("repo", {})
    if repo.get("private") is not False:
        if repo.get("private") is True:
            return None
        raise ValueError("GitHub did not establish repository visibility")
    author = detail.get("user", {}).get("login")
    if not isinstance(author, str) or not author:
        raise ValueError("GitHub did not establish the pull request author")
    if author.lower() != AUTHOR:
        return None
    if detail.get("merged") is not True:
        if detail.get("merged") is False:
            return None
        raise ValueError("GitHub did not establish the pull request merge state")
    repository = repo.get("full_name", "")
    if repository.lower() != f"{owner}/{name}".lower():
        raise ValueError("GitHub pull request repository mismatch")
    detail_url = detail.get("html_url")
    detail_identity = pr_identity(detail_url)
    if (detail_identity[0].lower(), detail_identity[1].lower(), detail_identity[2]) != (
            owner.lower(), name.lower(), number):
        raise ValueError("GitHub pull request URL mismatch")
    merged_at = detail.get("merged_at")
    timestamp(merged_at)
    title = detail.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("GitHub pull request title is missing")
    return {
        "repository": repository,
        "title": title,
        "url": detail_url,
        "merged_at": merged_at,
        "workflow_experiment": previous.get(detail_url.lower(), {}).get(
            "workflow_experiment", False),
    }


def collect(previous, *, now=None, fetch=None):
    """Return a replacement section only after all public evidence is read."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Verification time must include a timezone")
    now = now.astimezone(dt.timezone.utc)
    fetch = fetch or fetch_json
    user = fetch(f"{API}/users/{AUTHOR}")
    if not isinstance(user, dict) or user.get("login", "").lower() != AUTHOR:
        raise ValueError("GitHub user identity mismatch")
    start = timestamp(user.get("created_at")).date()
    if start > now.date():
        raise ValueError("GitHub account creation date is in the future")
    candidates = complete_search(fetch, start, now.date())
    old_entries = {entry["url"].lower(): entry for entry in previous.get("entries", [])}
    unique = {}
    for item in candidates:
        identity = pr_identity(item.get("html_url"))
        key = (identity[0].lower(), identity[1].lower(), identity[2])
        unique[key] = item
    # Search pagination is sequential; independent public PR reads can overlap.
    with ThreadPoolExecutor(max_workers=4) as pool:
        verified = list(pool.map(
            lambda item: verify_pull_request(fetch, item, old_entries), unique.values()))
    entries = {}
    for entry in verified:
        if entry is not None:
            entries[entry["url"].lower()] = entry
    ordered = sorted(entries.values(), key=lambda entry: (
        entry["merged_at"], entry["url"].lower()), reverse=True)
    result = dict(previous)
    result.update({
        "count": len(ordered),
        "verified_at": now.date().isoformat(),
        "url": QUERY_URL,
        "entries": ordered,
    })
    return result


def main(manifest_path=None, *, now=None, fetch=None):
    path = manifest_path or MANIFEST
    data = read(path)
    updated = collect(data.get("merged_prs", {}), now=now, fetch=fetch)
    data["merged_prs"] = updated
    write(path, data)
    print("Verified", updated["count"], "public merged pull requests as of",
          updated["verified_at"])


if __name__ == "__main__":
    main()
