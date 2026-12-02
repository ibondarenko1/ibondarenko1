import copy
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import render_profile_visuals

NS = {"svg": "http://www.w3.org/2000/svg"}


def registry(cves=1, prs=1, cisa=1):
    return {
        "published_cves": {"entries": [
            {"id": f"CVE-2099-{10000 + index}", "summary": "PRIVATE TEXT MUST NOT LEAK"}
            for index in range(cves)]},
        "merged_prs": {"count": prs, "entries": [
            {"url": f"https://github.com/example/project/pull/{index + 1}"}
            for index in range(prs)]},
        "cisa_ics": {"entries": [
            {"advisory": f"ICSA-99-{index + 1:03d}-01"}
            for index in range(cisa)]},
    }


class ProfileVisualTests(unittest.TestCase):
    def test_counts_follow_independent_registries_and_three_digit_growth(self):
        config = registry(cves=101, prs=27, cisa=1)
        assets = render_profile_visuals.build_assets(config)
        expected = {
            "metric-cves.svg": (101, "101 published CVEs"),
            "metric-prs.svg": (27, "27 merged pull requests"),
            "metric-cisa.svg": (1, "1 published CISA ICS advisories"),
        }
        for filename, (count, title) in expected.items():
            root = ET.fromstring(assets[filename])
            self.assertEqual(root.find("svg:title", NS).text, title)
            visible = root.findall("svg:text", NS)
            self.assertEqual(visible[0].text, str(count))
            self.assertEqual(root.get("viewBox"), "0 0 520 286")
            self.assertLessEqual(int(root.get("height")) / 2, 150)
        config["published_advisories"] = {"entries": [{"id": "GHSA-test-test-test"}]}
        self.assertEqual(render_profile_visuals.build_assets(config), assets)

    def test_inconsistent_count_or_duplicate_evidence_fails_before_writing(self):
        bad = []
        count = registry()
        count["merged_prs"]["count"] = 999
        bad.append(count)
        boolean = registry()
        boolean["merged_prs"]["count"] = True
        bad.append(boolean)
        for section in ("published_cves", "merged_prs", "cisa_ics"):
            duplicate = registry()
            duplicate[section]["entries"] *= 2
            if section == "merged_prs":
                duplicate[section]["count"] = 2
            bad.append(duplicate)
        with tempfile.TemporaryDirectory() as directory:
            for config in bad:
                with self.subTest(config=config), self.assertRaises(ValueError):
                    render_profile_visuals.write_assets(config, Path(directory) / "new")
                self.assertFalse((Path(directory) / "new").exists())

    def test_assets_have_accessible_text_and_no_external_content_or_registry_text(self):
        for content in render_profile_visuals.build_assets(registry()).values():
            root = ET.fromstring(content)
            identifiers = {node.get("id") for node in root.iter() if node.get("id")}
            self.assertEqual(set(root.get("aria-labelledby").split()), identifiers)
            self.assertEqual(root.get("role"), "img")
            self.assertTrue(root.find("svg:desc", NS).text)
            for node in root.iter():
                self.assertNotIn(node.tag.split("}")[-1], {"script", "foreignObject", "image", "a"})
                self.assertFalse(any(key.endswith("href") for key in node.attrib))
            self.assertNotIn("PRIVATE TEXT", content)
            self.assertNotIn("verified", content.lower())

    def test_failed_collection_does_not_change_snapshot_or_claim_freshness(self):
        config = registry()
        baseline = render_profile_visuals.build_assets(config)
        config["collection_status"] = {
            "merged_prs": {"status": "error", "last_attempt": "2099-01-02", "error": "Timeout"}}
        self.assertEqual(render_profile_visuals.build_assets(config), baseline)
        config["cisa_coordination"] = {"cases": [{"id": "private"}]}
        with self.assertRaises(ValueError):
            render_profile_visuals.build_assets(config)

    def test_repeated_writes_preserve_unchanged_files_and_updates_only_changed_total(self):
        config = registry()
        with tempfile.TemporaryDirectory() as directory:
            paths = render_profile_visuals.write_assets(config, directory)
            before = {path.name: (path.read_text(), path.stat().st_mtime_ns) for path in paths}
            self.assertEqual(render_profile_visuals.write_assets(config, directory), paths)
            for path in paths:
                self.assertEqual((path.read_text(), path.stat().st_mtime_ns), before[path.name])
            changed = copy.deepcopy(config)
            changed["published_cves"]["entries"].append({"id": "CVE-2099-99999"})
            render_profile_visuals.write_assets(changed, directory)
            self.assertNotEqual(paths[0].read_text(), before[paths[0].name][0])
            for path in paths[1:]:
                self.assertEqual((path.read_text(), path.stat().st_mtime_ns), before[path.name])

    def test_card_text_is_xml_escaped(self):
        content = render_profile_visuals._card(1, "01", "A & B", "C < D", "Title & text", "Use < safely")
        root = ET.fromstring(content)
        self.assertEqual(root.find("svg:title", NS).text, "Title & text")
        self.assertEqual(root.find("svg:desc", NS).text, "Use < safely")


if __name__ == "__main__":
    unittest.main()
