"""Verify Claude Code 3-way plugin/skill layout, frontmatter, and safety invariants."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "timebomb"
PLUGIN_DIR = REPO_ROOT / ".claude-plugin"

ALLOWED_FRONTMATTER_KEYS = {
    "name",
    "description",
    "license",
    "allowed-tools",
    "metadata",
    "compatibility",
}
HIDDEN_UNICODE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
FORBIDDEN_MARKERS_RE = re.compile(
    r"\b(?:" + "|".join(["TO" + "DO", "FIX" + "ME", "TB" + "D", "XX" + "X"]) + r")\b"
)


def parse_top_level_frontmatter(text: str) -> tuple[dict[str, str], str]:
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?", text, re.S)
    if not m:
        raise AssertionError("SKILL.md missing YAML frontmatter")
    raw, body = m.group(1), text[m.end() :]
    keys: dict[str, str] = {}
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0] in (" ", "\t"):
            continue
        if ":" not in line:
            raise AssertionError(f"Invalid frontmatter line: {line!r}")
        k, v = line.split(":", 1)
        keys[k.strip()] = v.strip().strip("'\"")
    return keys, body


class TestRepoLayout(unittest.TestCase):
    def test_no_root_skill_md(self) -> None:
        self.assertFalse((REPO_ROOT / "SKILL.md").exists())
        self.assertTrue((SKILL_DIR / "SKILL.md").is_file())

    def test_plugin_and_marketplace_json(self) -> None:
        plugin = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "timebomb")
        self.assertEqual(plugin["version"], "0.1.0")
        self.assertEqual(plugin["author"], {"name": "aymrnlac"})
        self.assertEqual(plugin["homepage"], "https://github.com/aymrnlac/timebomb")
        self.assertEqual(plugin["repository"], "https://github.com/aymrnlac/timebomb")
        self.assertEqual(plugin["license"], "MIT")
        self.assertIsInstance(plugin["keywords"], list)
        self.assertGreater(len(plugin["keywords"]), 0)

        market = json.loads((PLUGIN_DIR / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(market["name"], "timebomb")
        self.assertEqual(market["owner"], {"name": "aymrnlac"})
        self.assertIsInstance(market["plugins"], list)
        self.assertEqual(len(market["plugins"]), 1)
        entry = market["plugins"][0]
        self.assertEqual(entry["name"], "timebomb")
        self.assertEqual(entry["source"], "./")
        self.assertEqual(entry["version"], "0.1.0")

    def test_skill_md_frontmatter_and_rules(self) -> None:
        text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertLess(len(lines), 150)

        fm, body = parse_top_level_frontmatter(text)
        extra_keys = set(fm) - ALLOWED_FRONTMATTER_KEYS
        self.assertEqual(extra_keys, set(), f"Unexpected frontmatter keys: {extra_keys}")
        self.assertEqual(fm.get("name"), "timebomb")

        desc = fm.get("description", "")
        self.assertGreaterEqual(len(desc), 80)
        self.assertLessEqual(len(desc), 1024)
        self.assertNotIn("<", desc)
        self.assertNotIn(">", desc)

        self.assertIn("scripts/timebomb.py", body)
        self.assertIn("references/eol-sources.md", body)
        self.assertIn("CLOCK:", body)
        self.assertTrue((SKILL_DIR / "scripts" / "timebomb.py").is_file())
        self.assertTrue((SKILL_DIR / "references" / "eol-sources.md").is_file())

    def test_no_forbidden_markers_or_hidden_unicode(self) -> None:
        targets = list(SKILL_DIR.rglob("*"))
        readme = REPO_ROOT / "README.md"
        if readme.is_file():
            targets.append(readme)
        for path in targets:
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                HIDDEN_UNICODE_RE.search(text), f"Hidden Unicode found in {path}"
            )
            self.assertIsNone(
                FORBIDDEN_MARKERS_RE.search(text), f"Forbidden marker found in {path}"
            )


if __name__ == "__main__":
    unittest.main()
