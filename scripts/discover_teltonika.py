#!/usr/bin/env python3
"""Discover explicit public Teltonika credits missing from CVE List credits.

Security Centre renders reports client-side. Its public page bootstrap supplies
the anonymous Wix instance and the LIVE getReports web method used by that page.
This collector never uses a signed-in session, VINCE, or private case data.
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from discover_cves import CVE, MANIFEST
from profile_store import read, write

ORIGIN = "https://www.teltonika-networks.com"
CENTRE = ORIGIN + "/support/security-centre"
DISPATCHER = ORIGIN + "/_api/wix-code-public-dispatcher-ng/siteview"
TOKENS = ORIGIN + "/_api/v1/access-tokens"
# Observed in the public Security Centre page bundle, not a private API.
REPORTS_METHOD = "/_webMethods/backend/webMethods/pages/securityCenter.web.js/getReports.ajax"
PAGE_SIZE = 100
MAX_PAGES = 1000
NAME = re.compile(r"(?<!\w)Ievgen(?:\s+\(Jack\))?\s+Bondarenko(?!\w)", re.I)
HANDLE = re.compile(r"(?<![\w.-])@?ibondarenko1(?![\w-])", re.I)


class SourceError(RuntimeError):
    """The public source could not be completely and safely verified."""


class _BootstrapParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_model = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag == "script" and dict(attrs).get("id") == "wix-viewer-model":
            self.in_model = True

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_model = False

    def handle_data(self, data):
        if self.in_model:
            self.parts.append(data)


class _TextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def plain_text(value):
    parser = _TextParser()
    parser.feed(value)
    return " ".join(" ".join(parser.parts).split())


def get_public(url, headers=None):
    """Request public vendor data, keeping anonymous instance tokens in memory."""
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={
                "User-Agent": "public-research-profile/1.0",
                **(headers or {}),
            })
            with urllib.request.urlopen(request, timeout=60) as response:
                final = urllib.parse.urlsplit(response.geturl())
                if final.scheme != "https" or final.netloc != "www.teltonika-networks.com":
                    raise SourceError("Teltonika request left the official vendor origin")
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise SourceError(f"Teltonika public source returned HTTP {error.code}") from None
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise SourceError("Teltonika public source is unavailable") from None
        time.sleep(attempt + 1)


def parse_bootstrap(html):
    parser = _BootstrapParser()
    try:
        parser.feed(html.decode("utf-8"))
        model = json.loads("".join(parser.parts))
        configs = model["siteFeaturesConfigs"]
        settings = configs["elementorySupportWixCodeSdk"]
        app = configs["platform"]["bootstrapData"]["wixCodeBootstrapData"]["wixCodeAppDefinitionId"]
        if (settings["baseUrl"] != DISPATCHER or model["accessTokensUrl"] != TOKENS
                or settings["viewMode"] != "site"
                or not isinstance(settings["siteRevision"], int)
                or settings["siteRevision"] < 1
                or not re.fullmatch(r"[0-9a-f-]{36}", settings["gridAppId"])
                or not re.fullmatch(r"[0-9a-f-]{36}", app)):
            raise ValueError("unexpected public bootstrap")
        return settings, app
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise SourceError("Teltonika public page bootstrap is missing or has changed") from None


def request_json(fetch, url, headers=None):
    try:
        value = json.loads(fetch(url, headers=headers))
    except (TypeError, ValueError, UnicodeDecodeError):
        raise SourceError("Teltonika public source returned invalid JSON") from None
    if not isinstance(value, dict):
        raise SourceError("Teltonika public source returned an unexpected JSON shape")
    return value


def public_reports(fetch=None):
    """Read every page of the same LIVE collection exposed by Security Centre."""
    fetch = fetch or get_public
    settings, app = parse_bootstrap(fetch(CENTRE))
    tokens = request_json(fetch, TOKENS)
    try:
        instance = tokens["apps"][app]["instance"]
        if not isinstance(instance, str) or not instance:
            raise ValueError("missing anonymous instance")
    except (KeyError, TypeError, ValueError):
        raise SourceError("Teltonika anonymous public instance is unavailable") from None
    headers = {"x-wix-site-revision": str(settings["siteRevision"]),
               "x-vcache-req": "true", "Authorization": instance,
               "x-wix-app-instance": instance}
    reports, seen_rows = [], set()
    total_pages = total_count = None
    for page in range(1, MAX_PAGES + 1):
        arguments = [{"page": page, "pageSize": PAGE_SIZE, "search": "",
                      "languageCode": "en",
                      "sort": {"direction": "descending", "sortBy": "reportDate"}}]
        query = urllib.parse.urlencode({
            "gridAppId": settings["gridAppId"], "viewMode": "site",
            "serializedArgs": json.dumps(arguments, separators=(",", ":")),
            "tags": "SecurityReports",
        })
        payload = request_json(fetch, DISPATCHER + REPORTS_METHOD + "?" + query, headers)
        if payload.get("exception"):
            raise SourceError("Teltonika public getReports returned an exception")
        try:
            result = payload["result"]
            items = result["items"]
            count, pages = result["totalCount"], result["totalPages"]
            if (not isinstance(items, list) or not items
                    or type(count) is not int or count < 1
                    or type(pages) is not int or not 1 <= pages <= MAX_PAGES
                    or result["currentPage"] != page - 1
                    or result["pageSize"] != PAGE_SIZE
                    or result["length"] != len(items)
                    or pages != (count + PAGE_SIZE - 1) // PAGE_SIZE
                    or result["query"]["provider"]["environment"] != "LIVE"
                    or result["query"]["collectionName"] != "SecurityReports"):
                raise ValueError("invalid or nonpublic page")
            if total_pages is None:
                total_pages, total_count = pages, count
            if pages != total_pages or count != total_count:
                raise ValueError("collection changed during pagination")
            for item in items:
                row = item["_id"]
                if (not isinstance(row, str) or not row or row in seen_rows
                        or not all(isinstance(item[key], str)
                                   for key in ("id", "title", "creditsTo"))):
                    raise ValueError("missing or repeated report")
                seen_rows.add(row)
            reports.extend(items)
        except (KeyError, TypeError, ValueError):
            raise SourceError("Teltonika report schema or pagination changed; refusing partial results") from None
        if page == total_pages:
            if len(reports) != total_count:
                raise SourceError("Teltonika report collection is incomplete")
            return reports
    raise SourceError("Teltonika report pagination exceeded the verified limit")


def report_entry(report):
    # Only the vendor's explicit credit field is evidence. A name in the title,
    # description, timeline, or another researcher's report is not attribution.
    credit = plain_text(report.get("creditsTo", ""))
    if not (NAME.search(credit) or HANDLE.search(credit)):
        return None
    cve = report.get("id", "").strip().upper()
    if not CVE.fullmatch(cve):
        return None
    source = CENTRE + "?report=" + cve
    products = plain_text(report.get("productType", ""))
    return {"id": cve, "source": source,
            "product": "Teltonika Networks" + (": " + products if products else ""),
            "summary": plain_text(report["title"]),
            "credit": "acknowledged", "credit_source": source}


def discover_teltonika(is_published=None, fetch=None):
    if is_published is None:
        from discover_advisories import published_cve
        is_published = published_cve
    candidates = {}
    for report in public_reports(fetch):
        entry = report_entry(report)
        if entry:
            candidates.setdefault(entry["id"], entry)
    # Vendor acknowledgments alone do not establish CVE publication. Verify
    # each unique ID against the official CVE List before adding it to a count.
    return [entry for cve, entry in sorted(candidates.items()) if is_published(cve)]


def merge_registry(config, discovered):
    entries = config["published_cves"]["entries"]
    existing = {entry["id"]: entry for entry in entries}
    ids = {entry["id"] for entry in discovered}
    known = {entry["id"] for entry in entries
             if any(entry.get(key, "").startswith(CENTRE + "?report=")
                    for key in ("source", "credit_source"))}
    if known - ids:
        raise SourceError("Previously registered Teltonika credits could not be reverified: "
                          + ", ".join(sorted(known - ids)))
    added = 0
    for entry in discovered:
        previous = existing.get(entry["id"])
        if previous is None:
            entries.append(entry.copy())
            existing[entry["id"]] = entries[-1]
            added += 1
        else:
            # Keep curated product/fix wording. Add only missing public evidence.
            for key in ("source", "credit", "credit_source"):
                if not previous.get(key):
                    previous[key] = entry[key]
    entries.sort(key=lambda entry: entry["id"])
    return added


def main():
    config = read(MANIFEST)
    before = json.dumps(config, sort_keys=True)
    discovered = discover_teltonika()
    added = merge_registry(config, discovered)
    if json.dumps(config, sort_keys=True) != before:
        write(MANIFEST, config)
    print("Verified", len(discovered), "public Teltonika credits; added", added, "CVEs")


if __name__ == "__main__":
    main()
