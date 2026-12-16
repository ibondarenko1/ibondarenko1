#!/usr/bin/env python3
"""Discover public researcher credits across the global GitHub Advisory DB.

Both reviewed and unreviewed advisories are searched. The durable cursor and
three-day overlap catch updates after outages and later researcher credits.
This endpoint contains public global advisories, never private repository drafts.
"""
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import json
import os
import re
import tempfile
from urllib.parse import parse_qs, urlencode, urlsplit

from discover_advisories import GHSA, merge_entries, published_cve
from discover_cves import CVE, GITHUB_LOGIN, MANIFEST, get

ENDPOINT = "https://api.github.com/advisories"
OVERLAP_DAYS = 3
INITIAL_DAYS = 7


def global_entry(record, now):
    if (record.get("type") not in {"reviewed", "unreviewed"}
            or record.get("state", "published") != "published"
            or not record.get("published_at") or record.get("withdrawn_at")):
        return None
    role = next((credit.get("type") for credit in record.get("credits") or []
                 if ((credit.get("user") or {}).get("login") or "").lower() == GITHUB_LOGIN
                 and credit.get("type") in {"finder", "reporter"}), None)
    if role is None:
        return None
    published = datetime.fromisoformat(record["published_at"].replace("Z", "+00:00"))
    if published.tzinfo is None:
        raise ValueError("Global advisory publication date lacks timezone")
    if published > now:
        return None
    ghsa = record.get("ghsa_id", "")
    source = "https://github.com/advisories/" + ghsa
    if not GHSA.fullmatch(ghsa) or record.get("html_url") != source:
        raise ValueError("Invalid global advisory ID or source")
    packages = sorted({item["package"]["name"].strip()
                       for item in record.get("vulnerabilities", [])
                       if isinstance(item.get("package", {}).get("name"), str)
                       and item["package"]["name"].strip()})
    product = ", ".join(packages) or record.get("source_code_location")
    summary = record.get("summary", "").strip()
    if not isinstance(product, str) or not product.strip() or not summary:
        raise ValueError("Missing public global advisory product or summary")
    entry = {"id": ghsa, "source": source, "product": product.strip(),
             "summary": summary, "published_at": published.date().isoformat(), "credit": role}
    if record.get("cve_id"):
        if not CVE.fullmatch(record["cve_id"]):
            raise ValueError("Invalid global advisory CVE ID")
        entry["cve"] = record["cve_id"]
    return entry


def global_advisories(kind, start, end):
    params = {"type": kind, "updated": start.isoformat() + ".." + end.isoformat(),
              "sort": "updated", "direction": "asc", "per_page": "100"}
    url = ENDPOINT + "?" + urlencode(params)
    visited = set()
    while url:
        parsed = urlsplit(url)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if (url in visited or parsed.scheme != "https" or parsed.netloc != "api.github.com"
                or parsed.path != "/advisories" or parsed.fragment
                or any(query.get(key) != [value] for key, value in params.items())
                or set(query) - set(params) - {"after", "before"}):
            raise ValueError("Unexpected global advisory pagination URL")
        visited.add(url)
        # Authentication raises the public API quota; this endpoint cannot expose drafts.
        payload, headers = get(url, authenticated=True, with_headers=True)
        records = json.loads(payload)
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise ValueError("Unexpected global advisory response")
        yield from records
        links = headers.get("Link", headers.get("link", ""))
        matches = re.findall(r'<([^>]+)>;\s*rel="next"', links)
        if len(matches) > 1 or ('rel="next"' in links and not matches):
            raise ValueError("Malformed global advisory next-page link")
        url = matches[0] if matches else None


def refresh(config, now=None, is_published=published_cve):
    now = now or datetime.now(timezone.utc)
    end = now.date()
    previous = config.get("discovery", {}).get("global_advisories", {}).get("completed_through")
    if previous:
        checkpoint = date.fromisoformat(previous)
        if checkpoint > end:
            raise ValueError("Global advisory cursor is in the future")
        start = checkpoint - timedelta(days=OVERLAP_DAYS)
    else:
        start = end - timedelta(days=INITIAL_DAYS)
    entries = {}
    scanned = 0
    for kind in ("reviewed", "unreviewed"):
        for record in global_advisories(kind, start, end):
            scanned += 1
            entry = global_entry(record, now)
            if entry:
                entries[entry["id"]] = entry
    # A later API/CVE failure must not partially mutate the registry or cursor.
    updated = deepcopy(config)
    merge_entries(updated, list(entries.values()), is_published=is_published)
    updated.setdefault("discovery", {})["global_advisories"] = {
        "completed_through": end.isoformat(), "verified_at": end.isoformat(),
        "scan_started_at": start.isoformat(), "scanned_records": scanned,
        "source_url": ENDPOINT,
    }
    config.clear()
    config.update(updated)
    return len(entries), scanned


def main():
    with open(MANIFEST, encoding="utf-8") as stream:
        config = json.load(stream)
    credited, scanned = refresh(config)
    descriptor, temporary = tempfile.mkstemp(prefix=".global-advisories-", suffix=".json",
                                             dir=os.path.dirname(MANIFEST))
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(config, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temporary, MANIFEST)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print("Verified", credited, "researcher credits across", scanned,
          "updated public global advisories (reviewed and unreviewed)")


if __name__ == "__main__":
    main()
