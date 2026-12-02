#!/usr/bin/env python3
"""Refresh credited public CISA ICS advisories from CISA's complete CSAF repo.

A pinned full snapshot avoids RSS blocking, search indexing delays and missed
lookback windows. No VINCE data or private coordination cases are requested.
Only final, TLP:WHITE/CLEAR advisories with explicit researcher credit qualify.
"""
from datetime import datetime, timezone
import io
import json
import os
from pathlib import PurePosixPath
import re
import tarfile
import tempfile

from discover_cves import IDENTITY, MANIFEST, get

REPOSITORY = "cisagov/CSAF"
BRANCH = "develop"
REF_URL = "https://api.github.com/repos/" + REPOSITORY + "/git/ref/heads/" + BRANCH
SOURCE_URL = "https://github.com/" + REPOSITORY
ADVISORY = re.compile(r"ICSA-\d{2}-\d{3}-\d{2}")
PUBLIC_PATH = re.compile(
    r"csaf_files/OT/(?:white|clear)/\d{4}/icsa-\d{2}-\d{3}-\d{2}\.json"
)
REVISION = re.compile(r"[0-9a-f]{40}")


def utc_now():
    return datetime.now(timezone.utc)


def cisa_entry(document, path, now=None):
    """Return one credited public advisory; ordinary name mentions never count."""
    doc = document.get("document", {})
    acknowledgments = list(doc.get("acknowledgments", []))
    for vulnerability in document.get("vulnerabilities", []):
        acknowledgments.extend(vulnerability.get("acknowledgments", []))
    names = [name for item in acknowledgments for name in item.get("names", [])]
    if not any(isinstance(name, str) and IDENTITY.fullmatch(name.strip())
               for name in names):
        return None

    tracking = doc.get("tracking", {})
    tlp = doc.get("distribution", {}).get("tlp", {}).get("label", "").upper()
    if tracking.get("status") != "final" or tlp not in {"WHITE", "CLEAR"}:
        return None
    publisher = doc.get("publisher", {})
    if (publisher.get("name") != "CISA"
            or publisher.get("namespace", "").rstrip("/") != "https://www.cisa.gov"):
        return None
    advisory = tracking.get("id", "")
    if (not ADVISORY.fullmatch(advisory) or not PUBLIC_PATH.fullmatch(path)
            or PurePosixPath(path).stem.upper() != advisory):
        raise ValueError("CISA advisory ID/path mismatch")
    source = "https://www.cisa.gov/news-events/ics-advisories/" + advisory.lower()
    if not any(reference.get("category") == "self" and reference.get("url") == source
               for reference in doc.get("references", [])):
        raise ValueError("Missing canonical public CISA advisory reference for " + advisory)
    try:
        published = datetime.fromisoformat(tracking["initial_release_date"].replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid CISA publication date for " + advisory) from error
    if published.tzinfo is None:
        raise ValueError("CISA publication date must include a timezone")
    if published > (now or utc_now()):
        return None
    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Missing CISA advisory title for " + advisory)
    return {"advisory": advisory, "product": " ".join(title.split()),
            "published_at": published.astimezone(timezone.utc).date().isoformat(),
            "url": source}


def archive_entries(payload, revision, now=None):
    """Read a complete public snapshot without extracting files to disk."""
    if not REVISION.fullmatch(revision):
        raise ValueError("Invalid CISA source revision")
    entries = {}
    scanned = 0
    seen_paths = set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            parts = PurePosixPath(member.name).parts
            if len(parts) < 2 or any(part in {".", ".."} for part in parts):
                continue
            path = str(PurePosixPath(*parts[1:]))
            if not PUBLIC_PATH.fullmatch(path):
                continue
            if path in seen_paths:
                raise ValueError("Duplicate CISA snapshot path: " + path)
            seen_paths.add(path)
            scanned += 1
            document = json.load(archive.extractfile(member))
            entry = cisa_entry(document, path, now=now)
            if entry is None:
                continue
            entry["credit_source"] = SOURCE_URL + "/blob/" + revision + "/" + path
            advisory = entry["advisory"]
            if advisory in entries:
                raise ValueError("Duplicate CISA advisory in snapshot: " + advisory)
            entries[advisory] = entry
    if not scanned:
        raise RuntimeError("CISA snapshot contained no public ICS advisories")
    return sorted(entries.values(), key=lambda item: item["advisory"]), scanned


def discover_cisa(now=None):
    """Pin one official commit, then inspect every public historical ICS file."""
    # This fixed official public repository has no private case content. Use
    # the Actions token's API quota instead of the runner's shared anonymous IP.
    reference = json.loads(get(REF_URL, authenticated=True))
    if reference.get("ref") != "refs/heads/" + BRANCH:
        raise ValueError("Unexpected CISA repository reference")
    obj = reference.get("object", {})
    revision = obj.get("sha", "")
    if obj.get("type") != "commit" or not REVISION.fullmatch(revision):
        raise ValueError("Invalid CISA repository commit")
    url = "https://codeload.github.com/" + REPOSITORY + "/tar.gz/" + revision
    payload = get(url, accept="application/gzip", authenticated=False)
    entries, scanned = archive_entries(payload, revision, now=now)
    return entries, {"source_url": SOURCE_URL, "source_revision": revision,
                     "scanned_documents": scanned}


def merge_registry(config, entries, evidence, now=None):
    """Replace only a complete scan; disappearing credits need explicit review."""
    registry = config["cisa_ics"]
    discovered = {entry["advisory"] for entry in entries}
    if len(discovered) != len(entries):
        raise ValueError("Duplicate CISA discovery result")
    missing = {entry["advisory"] for entry in registry["entries"]} - discovered
    if missing:
        raise RuntimeError("Previously verified CISA credits absent from snapshot: "
                           + ", ".join(sorted(missing)))
    registry.update(evidence)
    registry["entries"] = entries
    registry["verified_at"] = (now or utc_now()).date().isoformat()


def main():
    with open(MANIFEST, encoding="utf-8") as stream:
        config = json.load(stream)
    now = utc_now()
    entries, evidence = discover_cisa(now=now)
    merge_registry(config, entries, evidence, now=now)
    directory = os.path.dirname(MANIFEST)
    descriptor, temporary = tempfile.mkstemp(prefix=".cisa-", suffix=".json", dir=directory)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(config, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temporary, MANIFEST)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print("Verified", len(entries), "public CISA ICS researcher credits across",
          evidence["scanned_documents"], "advisories at", evidence["source_revision"][:12])


if __name__ == "__main__":
    main()
