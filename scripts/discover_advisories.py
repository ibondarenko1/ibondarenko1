#!/usr/bin/env python3
"""Import public researcher credits absent from CVE List finder fields.

GitHub API reads use the workflow quota and request only public repositories and
published advisories with accepted finder/reporter credits. OPC Foundation CSAF
documents must be final and TLP:WHITE/CLEAR.
GCVE/GHSA records remain separate from the CVE count until a CVE is PUBLISHED.
"""
import json
import re
import urllib.error
from pathlib import PurePosixPath
from urllib.parse import parse_qs, urlsplit

from discover_cves import CVE, GITHUB_LOGIN, IDENTITY, MANIFEST, get

GHSA = re.compile(r"^GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}$")
GCVE = re.compile(r"^GCVE-\d+-\d{4}-\d+$")
OPC_REPO = "OPCFoundation/OPC-SecurityAdvisories"
OPC_PATH = re.compile(r"^csaf/\d{4}/\d{3}/gcve-\d+-\d{4}-\d+\.json$")
PUBLIC_ADVISORY_FIELDS = {
    "ghsa_id", "cve_id", "state", "published_at", "withdrawn_at", "html_url",
    "summary", "vulnerabilities", "credits_detailed",
}


def public_json(url, authenticated=False):
    return json.loads(get(url, authenticated=authenticated))


def require_public_repository(repository):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Invalid public advisory repository")
    record = public_json("https://api.github.com/repos/" + repository, authenticated=True)
    if (record.get("private") is not False
            or record.get("full_name", "").lower() != repository.lower()):
        raise ValueError("Advisory source must be the expected public repository")
    repository_id = record.get("id")
    if isinstance(repository_id, bool) or not isinstance(repository_id, int) or repository_id <= 0:
        raise ValueError("Invalid public advisory repository ID")
    return repository_id


def public_advisory_page(url):
    """Public GET needs no advisory permission, even with a scoped Actions token."""
    try:
        return get(url, authenticated=True, with_headers=True)
    except urllib.error.HTTPError as error:
        if error.code != 403 or error.headers.get("X-RateLimit-Remaining") == "0":
            raise
        # Some GitHub token integrations reject public advisory reads. Fall back
        # only for that permission error; quota failures remain visible failures.
        try:
            message = json.loads(error.read()).get("message", "").lower().rstrip(".")
        except (ValueError, AttributeError):
            raise error
        if message not in {"resource not accessible by integration",
                           "resource not accessible by personal access token"}:
            raise
        return get(url, authenticated=False, with_headers=True)


def github_advisories(repository):
    repository_id = require_public_repository(repository)
    prefix = "https://api.github.com/repos/" + repository + "/security-advisories"
    # GitHub emits its numeric canonical route in Link headers (observed for
    # vllm-project/vllm). Bind it to the same already-verified public repository.
    paths = {"/repos/" + repository + "/security-advisories",
             "/repositories/" + str(repository_id) + "/security-advisories"}
    url = prefix + "?state=published&sort=updated&direction=desc&per_page=100"
    visited = set()
    while url:
        parsed = urlsplit(url)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if (url in visited or parsed.scheme != "https" or parsed.netloc != "api.github.com"
                or parsed.path not in paths
                or parsed.fragment or query.get("state") != ["published"]
                or set(query) - {"state", "sort", "direction", "per_page", "after", "before"}):
            raise ValueError("Unexpected GitHub advisory pagination URL")
        visited.add(url)
        payload, headers = public_advisory_page(url)
        records = json.loads(payload)
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise ValueError("Unexpected GitHub advisory response")
        for record in records:
            if record.get("state") != "published":
                raise ValueError("Public advisory query returned an unpublished record")
            # Do not retain collaboration lists, private-fork metadata or other
            # fields that authentication may expose beside a published advisory.
            yield {key: value for key, value in record.items() if key in PUBLIC_ADVISORY_FIELDS}
        match = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", ""))
        url = match.group(1) if match else None


def github_entry(advisory, repository):
    if (advisory.get("state") != "published"
            or not advisory.get("published_at") or advisory.get("withdrawn_at")):
        return None
    role = next((credit.get("type") for credit in advisory.get("credits_detailed") or []
                 if ((credit.get("user") or {}).get("login") or "").lower() == GITHUB_LOGIN
                 and credit.get("state") == "accepted"
                 and credit.get("type") in {"finder", "reporter"}), None)
    if role is None:
        return None
    ghsa = advisory.get("ghsa_id", "")
    if not GHSA.fullmatch(ghsa):
        raise ValueError("Invalid GitHub advisory ID")
    source = "https://github.com/" + repository + "/security/advisories/" + ghsa
    if advisory.get("html_url") != source:
        raise ValueError("GitHub advisory source mismatch")
    packages = sorted({item["package"]["name"]
                       for item in advisory.get("vulnerabilities", [])
                       if item.get("package", {}).get("name")})
    entry = {"id": ghsa, "source": source,
             "product": ", ".join(packages) or repository,
             "summary": advisory["summary"].strip(),
             "published_at": advisory["published_at"][:10], "credit": role}
    if advisory.get("cve_id"):
        if not CVE.fullmatch(advisory["cve_id"]):
            raise ValueError("Invalid advisory CVE ID")
        entry["cve"] = advisory["cve_id"]
    return entry


def opc_entries(document, path):
    doc = document.get("document", {})
    tracking = doc.get("tracking", {})
    tlp = doc.get("distribution", {}).get("tlp", {}).get("label", "").upper()
    if tracking.get("status") != "final" or tlp not in {"WHITE", "CLEAR"}:
        return []
    results = []
    for vulnerability in document.get("vulnerabilities", []):
        names = [name for credit in vulnerability.get("acknowledgments", [])
                 for name in credit.get("names", [])]
        if not any(IDENTITY.fullmatch(name.strip()) for name in names):
            continue
        gcve = next((item["text"] for item in vulnerability.get("ids", [])
                     if item.get("system_name") == "GCVE"), "")
        if not GCVE.fullmatch(gcve) or PurePosixPath(path).stem.upper() != gcve:
            raise ValueError("OPC advisory ID/path mismatch")
        entry = {"id": gcve,
                 "source": "https://github.com/" + OPC_REPO + "/blob/latest/"
                           + str(PurePosixPath(path).parent) + "/README.md",
                 "product": document["product_tree"]["branches"][0]["name"],
                 "summary": vulnerability["title"].strip(),
                 "published_at": tracking["initial_release_date"][:10]}
        cve = vulnerability.get("cve") or next(
            (item["text"] for item in vulnerability.get("ids", [])
             if item.get("system_name") == "CVE"), None)
        if cve:
            if not CVE.fullmatch(cve):
                raise ValueError("Invalid OPC advisory CVE ID")
            entry["cve"] = cve
        results.append(entry)
    return results


def discover_opc():
    require_public_repository(OPC_REPO)
    tree = public_json("https://api.github.com/repos/" + OPC_REPO
                       + "/git/trees/latest?recursive=1", authenticated=True)
    if tree.get("truncated"):
        raise RuntimeError("Incomplete OPC advisory tree")
    for item in tree["tree"]:
        path = item["path"]
        if item["type"] == "blob" and OPC_PATH.fullmatch(path):
            document = public_json("https://raw.githubusercontent.com/" + OPC_REPO
                                   + "/latest/" + path)
            yield from opc_entries(document, path)


def published_cve(cve):
    year, number = CVE.fullmatch(cve).groups()
    bucket = number[:-3] + "xxx"
    url = ("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
           + year + "/" + bucket + "/" + cve + ".json")
    try:
        record = public_json(url)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    meta = record.get("cveMetadata", {})
    if meta.get("cveId") != cve:
        raise ValueError("CVE source ID mismatch")
    return meta.get("state") == "PUBLISHED"


def merge_entries(config, discovered, is_published=published_cve):
    cves = config["published_cves"]["entries"]
    advisories = config.setdefault("published_advisories", {"entries": []})["entries"]
    cve_ids = {item["id"] for item in cves}
    advisory_ids = {item["id"] for item in advisories}
    for entry in discovered:
        cve = entry.get("cve")
        if cve and (cve in cve_ids or is_published(cve)):
            if cve not in cve_ids:
                cves.append({**{key: value for key, value in entry.items()
                                if key not in {"id", "cve", "published_at"}}, "id": cve})
                cve_ids.add(cve)
            # Retain a vendor GCVE as a separate identifier, while the numeric
            # CVE count comes only from the unique published_cves registry.
            if entry["id"].startswith("GHSA-"):
                advisories[:] = [item for item in advisories if item["id"] != entry["id"]]
                advisory_ids.discard(entry["id"])
                continue
        if entry["id"] not in advisory_ids:
            advisories.append(entry.copy())
            advisory_ids.add(entry["id"])
        elif cve:
            next(item for item in advisories if item["id"] == entry["id"])["cve"] = cve
    cves.sort(key=lambda item: item["id"])
    advisories.sort(key=lambda item: item["id"])


def main():
    with open(MANIFEST, encoding="utf-8") as stream:
        config = json.load(stream)
    before = json.dumps(config, sort_keys=True)
    discovered = []
    sources = config["advisory_sources"]
    for repository in sources["github_repositories"]:
        for advisory in github_advisories(repository):
            entry = github_entry(advisory, repository)
            if entry:
                discovered.append(entry)
    if sources.get("opc_foundation_csaf"):
        discovered.extend(discover_opc())
    merge_entries(config, discovered)
    if json.dumps(config, sort_keys=True) != before:
        with open(MANIFEST, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(config, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    print("Verified", len(discovered), "public advisory credits; total",
          len(config["published_cves"]["entries"]), "CVEs and",
          len(config["published_advisories"]["entries"]), "other advisory records")


if __name__ == "__main__":
    main()
