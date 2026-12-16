#!/usr/bin/env python3
"""Discover newly credited CVEs from the official CVE List release deltas."""
import datetime as dt
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

from profile_store import read, write

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "data", "profile_badges.json")
RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
GITHUB_LOGIN = "ibondarenko1"
IDENTITY = re.compile(r"^Ievgen(?:\s+\(Jack\))?\s+Bondarenko$", re.I)
CISA_CREDIT = re.compile(
    r"^Ievgen(?:\s+\(Jack\))?\s+Bondarenko reported (?:this vulnerability|these vulnerabilities) to CISA\.$",
    re.I,
)
CVE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
DELTA_MEMBER = re.compile(r"^deltaCves/(CVE-\d{4}-\d{4,})\.json$")
DELTA_ASSET = re.compile(
    r"^(\d{4}-\d{2}-\d{2})_delta_CVEs_at_(?:\d{4}Z|end_of_day)\.zip$"
)
LOOKBACK_DAYS = 3
TRANSIENT_HTTP = {429, 500, 502, 503, 504}


def get(url, accept="application/vnd.github+json", attempts=5,
        authenticated=True, with_headers=False):
    """Fetch a URL, retrying bounded transient server and rate-limit errors."""
    for attempt in range(attempts):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": accept,
                "User-Agent": "ibondarenko1-cve-monitor",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        token = os.environ.get("GITHUB_TOKEN", "")
        if authenticated and token and url.startswith("https://api.github.com/"):
            req.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                payload = response.read()
                return (payload, response.headers) if with_headers else payload
        except urllib.error.HTTPError as error:
            if error.code not in TRANSIENT_HTTP or attempt + 1 == attempts:
                raise
            retry_after = error.headers.get("Retry-After", "")
            delay = float(retry_after) if retry_after.isdigit() else min(2 ** attempt, 30)
            print("HTTP", error.code, "from", url, "- retrying in", delay, "seconds")
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError):
            if attempt + 1 == attempts:
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def credit_role(record):
    meta = record.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    containers = record.get("containers", {})
    # Only structured finder/reporter credits. The CISA sentence is a known
    # structured credit format, not an arbitrary mention in a description.
    for container in [containers.get("cna", {}), *containers.get("adp", [])]:
        for credit in container.get("credits", []):
            name = credit.get("value", "").strip()
            role = credit.get("type", "").lower()
            if role in {"finder", "reporter"} and (
                    IDENTITY.fullmatch(name) or CISA_CREDIT.fullmatch(name)
                    or name.lower() in {GITHUB_LOGIN, "@" + GITHUB_LOGIN}):
                return role
    return None


def credited(record):
    return credit_role(record) is not None


def latest_delta_assets(releases, start_date, end_date, optional_end=False):
    """Select the newest cumulative delta asset for each UTC calendar day."""
    selected = {}
    for release in releases:
        stamp = dt.datetime.fromisoformat(release["published_at"].replace("Z", "+00:00"))
        matched = [
            (DELTA_ASSET.fullmatch(asset.get("name", "")), asset)
            for asset in release.get("assets", [])
        ]
        assets = [(match, asset) for match, asset in matched if match]
        if not assets:
            continue
        if len(assets) != 1:
            raise ValueError("Expected one CVE delta asset in release " + release["tag_name"])
        match, asset = assets[0]
        day = dt.date.fromisoformat(match.group(1))
        if day < start_date or day > end_date:
            continue
        current = selected.get(day)
        if current is None or stamp > current[0]:
            selected[day] = (stamp, asset)
    expected = {
        start_date + dt.timedelta(days=offset)
        for offset in range((end_date - start_date).days + 1)
    }
    missing = sorted(expected - set(selected))
    if optional_end:
        missing = [day for day in missing if day != end_date]
    if missing:
        raise RuntimeError(
            "No CVE delta release found for: " + ", ".join(day.isoformat() for day in missing)
        )
    return [selected[day][1] for day in sorted(selected)]


def discovery_start(config, now):
    start = (now - dt.timedelta(days=LOOKBACK_DAYS)).date()
    cursor = config.get("discovery", {}).get("cve_list", {}).get("completed_through")
    if cursor:
        completed = dt.date.fromisoformat(cursor)
        if completed >= now.date():
            raise ValueError("CVE discovery cursor is in the future")
        start = min(start, completed - dt.timedelta(days=1))
    return start


def discover_delta_assets(now, start_date=None):
    start_date = start_date or (now - dt.timedelta(days=LOOKBACK_DAYS)).date()
    end_date = now.date()
    releases = []
    page = 1
    while True:
        url = RELEASES + "?per_page=100&page=" + str(page)
        batch = json.loads(get(url))
        if not isinstance(batch, list):
            raise ValueError("Unexpected GitHub releases response")
        releases.extend(batch)
        if len(batch) < 100:
            break
        oldest = min(
            dt.datetime.fromisoformat(item["published_at"].replace("Z", "+00:00")).date()
            for item in batch
        )
        if oldest < start_date:
            break
        page += 1
        if page > 1000:
            raise RuntimeError("CVE release history is too large; cursor was not advanced")
    return latest_delta_assets(releases, start_date, end_date, optional_end=True)


def archive_records(payload):
    """Yield validated CVE IDs and raw records from an official delta archive."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            match = DELTA_MEMBER.fullmatch(item.filename)
            if not match:
                raise ValueError("Unexpected CVE delta archive member: " + item.filename)
            yield match.group(1), archive.read(item)


def inspect_record(cve_id, payload):
    record = json.loads(payload)
    if record.get("cveMetadata", {}).get("cveId") != cve_id:
        raise ValueError("Record ID mismatch for " + cve_id)
    if credited(record):
        return {"id": cve_id, "source": "https://www.cve.org/CVERecord?id=" + cve_id,
                "credit": credit_role(record)}
    return None


def cve_record(cve_id):
    year, number = CVE.fullmatch(cve_id).groups()
    url = ("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
           + year + "/" + number[:-3] + "xxx/" + cve_id + ".json")
    record = json.loads(get(url, authenticated=False))
    metadata = record.get("cveMetadata", {})
    if metadata.get("cveId") != cve_id:
        raise ValueError("Record ID mismatch for " + cve_id)
    if metadata.get("state") not in {"PUBLISHED", "REJECTED"}:
        raise ValueError("Unexpected publication state for " + cve_id)
    return record


def reconcile_publication(entries):
    """Recheck existing IDs, including vendor-credited CVEs without CNA credits."""
    ids = [entry["id"] for entry in entries]
    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(cve_record, ids))
    published = {record["cveMetadata"]["cveId"] for record in records
                 if record["cveMetadata"]["state"] == "PUBLISHED"}
    return [entry for entry in entries if entry["id"] in published]


def completed_through(assets, start, today):
    complete = {dt.date.fromisoformat(asset["name"][:10]) for asset in assets
                if asset["name"].endswith("_at_end_of_day.zip")}
    yesterday = today - dt.timedelta(days=1)
    required = {start + dt.timedelta(days=offset)
                for offset in range((yesterday - start).days + 1)}
    missing = sorted(required - complete)
    if missing:
        raise RuntimeError("Incomplete past CVE days; cursor was not advanced: "
                           + ", ".join(day.isoformat() for day in missing))
    return yesterday


def main():
    now = dt.datetime.now(dt.timezone.utc)
    data = read(MANIFEST)
    start = discovery_start(data, now)
    assets = discover_delta_assets(now, start)
    completed = completed_through(assets, start, now.date())
    entries = data["published_cves"]["entries"]
    existing = {entry["id"] for entry in entries}

    # Each selected archive is cumulative from that day's baseline. Process the
    # days in order and retain only the newest form of a matching record.
    seen = set()
    possible = {}
    for asset in assets:
        name = asset["name"]
        print("Downloading", name)
        payload = get(asset["browser_download_url"], accept="application/octet-stream")
        for cve_id, record in archive_records(payload):
            if not CVE.fullmatch(cve_id):
                raise ValueError("Invalid CVE ID in delta archive: " + cve_id)
            seen.add(cve_id)
            if b"ievgen" in record.lower() or b"bondarenko" in record.lower():
                possible[cve_id] = record
            else:
                possible.pop(cve_id, None)

    print("Inspected", len(seen), "new or updated records from", len(assets), "archives")
    discovered = []
    for cve_id, payload in possible.items():
        entry = inspect_record(cve_id, payload)
        if entry is not None and cve_id not in existing:
            discovered.append(entry)
    entries.extend(discovered)
    entries = reconcile_publication(entries)
    entries.sort(key=lambda item: item["id"])
    data["published_cves"]["entries"] = entries
    data["published_cves"]["verified_at"] = now.date().isoformat()
    # Advance only across complete end-of-day archives. A missing archive for
    # the current UTC day is normal; older gaps still fail the collection.
    data.setdefault("discovery", {})["cve_list"] = {
        "completed_through": completed.isoformat(),
        "scanned_from": start.isoformat(),
    }
    write(MANIFEST, data)
    print("Added", len(discovered), "new CVEs; total", len(entries))


if __name__ == "__main__":
    main()
