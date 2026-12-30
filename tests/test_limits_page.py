"""docs/LIMITS.md tells people numbers. A row with a source has to say what the code says."""
import json
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CRATES = REPO / "poc/reach-core/crates"
ROW = re.compile(r"^\| (.+?) \|.*\| `([\w/.-]+\.rs) ([A-Z_]+)((?: / \d+)*)` \|$", re.M)


def constant(path, name, seen=()):
    text = (CRATES / path).read_text(encoding="utf-8")
    found = re.search(rf"const {name}: \w+ =\s*([^;]+);", text)
    if not found or name in seen:
        raise AssertionError(f"{path} has no constant {name}")
    value = found.group(1).replace("_", "")
    if not re.fullmatch(r"[\d\s*+/()]+", value):
        raise AssertionError(f"{path} {name} is not a plain number: {value}")
    return eval(value)  # digits and operators only, as the line above makes sure


class Limits(unittest.TestCase):
    def test_every_core_setting_says_when_it_changes(self):
        source = (CRATES / "reach-core/src/config.rs").read_text()
        config = source.split("pub struct Config {", 1)[1].split("\n}", 1)[0]
        table = (REPO / "docs/LIMITS.md").read_text().split("## What needs a restart", 1)[1].split("\n## ", 1)[0]
        for field in re.findall(r"^    pub(?:\(crate\))? (\w+):", config, re.M):
            if field != "source":
                self.assertIn(f"`{field}`", table)

    def test_browser_and_desktop_text_limits(self):
        page = (REPO / "docs/UNIVERSAL_BROWSER.md").read_text()
        policy = (REPO / "poc/browser/universal_policy.mjs").read_text()
        limit = constant("reach-core/src/desktop/mcp.rs", "MAX_TYPED")
        self.assertEqual(limit, 10_000)
        self.assertIn(f"refFillMaxLength={limit};", policy)
        self.assertIn("refTypeMaxLength=refFillMaxLength;", policy)
        for action in ("fill", "type"):
            self.assertRegex(page, rf"`{action}`[^.]*?up to {limit:,} characters")
        self.assertIn(f"RDP accepts up to {limit:,} Unicode code points", page)
        for name in ("REACH_SKILL", "LIMITS", "WORKER_PROTOCOL"):
            self.assertIn(f"{limit:,} Unicode code points", (REPO / f"docs/{name}.md").read_text())
        wire = constant("reach-core/src/desktop/control.rs", "MAX_TEXT_CODE_POINTS")
        self.assertEqual(wire, 512)
        self.assertIn(f"(1..={wire}).contains(&count)", (REPO / "poc/rdp/worker/src/main.rs").read_text())
        self.assertIn(f"textParts(text,{wire})", (REPO / "poc/mcp/viewer/shell.js").read_text())
        self.assertIn(f"{wire} Unicode code points", (REPO / "docs/LIVE_VIEWER.md").read_text())
        catalog = json.loads((REPO / "poc/reach-core/contract/gateway_catalog.json").read_text())
        for profile in ("generic", "desktop"):
            tools = {tool["name"]: tool for tool in catalog["profiles"][profile]}
            for name in ("browser_act_ref", "browser_batch"):
                self.assertIn(f"{limit} Unicode code points", tools[name]["description"])
                schema = json.dumps(tools[name]["inputSchema"])
                lengths = re.findall(r'"text": \{(?:"type": "string", |"minLength": 1, )?"maxLength": (\d+)', schema)
                self.assertIn(str(limit), lengths)
                self.assertLessEqual(set(lengths), {"256", str(limit)})

    def test_every_number_with_a_source_is_the_one_of_the_code(self):
        rows = ROW.findall((REPO / "docs/LIMITS.md").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(rows), 12)
        for said, path, name, scale in rows:
            value = constant(path, name)
            for part in re.findall(r"\d+", scale):
                value //= int(part)
            numbers = [int(n.replace(",", "")) for n in re.findall(r"\d[\d,]*", said)]
            self.assertIn(value, numbers, f"{said}: {path} {name} is {value}")


if __name__ == "__main__":
    unittest.main()
