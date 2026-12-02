"""Render the profile's public evidence totals as local, dependency-free SVGs.

The registry is the single source for these assets. Collection freshness belongs
in the README's source status section, so a failed refresh cannot make an image
claim that its preserved snapshot was just verified.
"""

import argparse
from html import escape
import json
import os
from pathlib import Path
import re
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRECTORY = ROOT / "assets" / "profile"
DEFAULT_REGISTRY = ROOT / "data" / "profile_badges.json"


def _entries(config, section, identifier, pattern=None):
    """Reject malformed or duplicate records instead of drawing inflated totals."""
    group = config.get(section)
    if not isinstance(group, dict) or not isinstance(group.get("entries"), list):
        raise ValueError(f"{section}.entries must be a list")
    entries = group["entries"]
    seen = set()
    for entry in entries:
        value = entry.get(identifier) if isinstance(entry, dict) else None
        if not isinstance(value, str) or not value or (pattern and not re.fullmatch(pattern, value)):
            raise ValueError(f"{section} contains an invalid {identifier}")
        if value in seen:
            raise ValueError(f"{section} contains a duplicate {identifier}: {value}")
        seen.add(value)
    return entries


def _card(count, index, kicker, label, title, description):
    """Keep card geometry stable while allowing the registry totals to grow."""
    number = str(count)
    number_size = min(136, max(1, int(420 / (len(number) * 0.64))))
    title_id = f"metric-{index}-title"
    desc_id = f"metric-{index}-desc"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="520" height="286" viewBox="0 0 520 286" role="img" aria-labelledby="{title_id} {desc_id}">
  <title id="{title_id}">{escape(title)}</title>
  <desc id="{desc_id}">{escape(description)}</desc>
  <rect width="520" height="286" fill="#050506"/>
  <rect x="0.5" y="0.5" width="519" height="285" fill="none" stroke="#ECE7DE" stroke-opacity="0.14"/>
  <path d="M32 57.5H488" fill="none" stroke="#ECE7DE" stroke-opacity="0.14"/>
  <g font-family="'IBM Plex Mono', Menlo, Consolas, monospace" font-size="14" letter-spacing="1.6">
    <text x="32" y="37" fill="#7FD6E2">{escape(kicker)}</text>
    <text x="488" y="37" fill="#9C9B98" text-anchor="end">{index}</text>
  </g>
  <text x="29" y="190" fill="#ECE7DE" font-family="'Instrument Serif', Georgia, 'Times New Roman', serif" font-size="{number_size}" letter-spacing="-3">{number}</text>
  <text x="32" y="244" fill="#ECE7DE" font-family="'Instrument Serif', Georgia, 'Times New Roman', serif" font-size="29">{escape(label)}</text>
  <path d="M466 240L486 220M470 220H486V236" fill="none" stroke="#7FD6E2" stroke-width="1.5"/>
</svg>
'''


def build_assets(config):
    """Return filename → SVG, with totals derived from validated registry rows."""
    if not isinstance(config, dict):
        raise ValueError("The public profile registry must be an object")
    if "cisa_coordination" in config:
        raise ValueError("Private coordination data must not enter public profile assets")
    cves = _entries(config, "published_cves", "id", r"CVE-\d{4}-\d{4,}")
    prs = _entries(config, "merged_prs", "url", r"https://github\.com/[^/]+/[^/]+/pull/\d+")
    cisa = _entries(config, "cisa_ics", "advisory", r"ICSA-\d{2}-\d{3}-\d{2}(?:[A-Z])?")
    declared_prs = config["merged_prs"].get("count")
    if type(declared_prs) is not int or declared_prs != len(prs):
        raise ValueError("merged_prs.count must equal the number of merged PR entries")

    return {
        "metric-cves.svg": _card(
            len(cves), "01", "PUBLIC RESEARCH", "Published CVEs",
            f"{len(cves)} published CVEs",
            f"{len(cves)} distinct published CVE records in the public research registry. "
            "Follow the image link for the individual records and sources."),
        "metric-prs.svg": _card(
            len(prs), "02", "UPSTREAM WORK", "Merged PRs",
            f"{len(prs)} merged pull requests",
            f"{len(prs)} distinct merged pull requests in the public contribution registry. "
            "Follow the image link for the individual contributions."),
        "metric-cisa.svg": _card(
            len(cisa), "03", "PUBLIC ADVISORIES", "CISA advisories",
            f"{len(cisa)} published CISA ICS advisories",
            f"Researcher credit in {len(cisa)} distinct published CISA ICS advisories. "
            "This counts public advisories, not private coordination cases. "
            "Follow the image link for the individual advisories and sources."),
    }


def write_assets(config, directory=None):
    """Write all validated cards atomically, preserving unchanged files' mtimes."""
    assets = build_assets(config)
    destination = Path(directory) if directory is not None else DEFAULT_DIRECTORY
    destination.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, content in assets.items():
        path = destination / name
        paths.append(path)
        if path.exists() and path.read_text(encoding="utf-8") == content:
            continue
        descriptor, temporary = tempfile.mkstemp(prefix=".metric-", suffix=".svg", dir=destination)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(content)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--output", type=Path, default=DEFAULT_DIRECTORY)
    args = parser.parse_args()
    with args.data.open(encoding="utf-8") as stream:
        config = json.load(stream)
    for path in write_assets(config, args.output):
        print(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path)


if __name__ == "__main__":
    main()
