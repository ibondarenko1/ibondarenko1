#!/usr/bin/env python3
"""Refresh independent public sources and expose failures without losing good data."""
import datetime as dt
import importlib
import os
import traceback

from discover_cves import MANIFEST
from profile_store import read, write
import update_readme

COLLECTORS = (
    ("merged_prs", "discover_merged_prs"),
    ("cisa_ics", "discover_cisa"),
    ("cve_list", "discover_cves"),
    ("vendor_advisories", "discover_advisories"),
    ("global_advisories", "discover_global_advisories"),
    ("teltonika", "discover_teltonika"),
)


def run_collectors(collectors, manifest=MANIFEST, now=None):
    """Commit each source independently; failed attempts retain its previous data."""
    stamp = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    failed = []
    for name, collect in collectors:
        before = read(manifest)
        print("\nCollecting", name, flush=True)
        try:
            collect()
            current = read(manifest)
            state = {"status": "ok", "last_attempt": stamp, "last_success": stamp}
        except Exception as error:
            # Even a collector that failed after writing cannot leave a partial
            # update or advance its cursor. Previous successful sources survive.
            current = before
            state = dict(before.get("collection_status", {}).get(name, {}))
            state.update(status="error", last_attempt=stamp, error=type(error).__name__)
            failed.append(name)
            traceback.print_exc()
        current.setdefault("collection_status", {})[name] = state
        write(manifest, current)
    return failed


def invoke(module):
    return lambda: importlib.import_module(module).main()


def main():
    failed = run_collectors([(name, invoke(module)) for name, module in COLLECTORS])
    update_readme.main()
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(update_readme.build_collection_status(read(MANIFEST)) + "\n")
    if failed:
        print("Sources requiring attention:", ", ".join(failed))
        return 1
    print("All public sources refreshed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
