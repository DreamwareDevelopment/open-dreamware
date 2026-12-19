"""Pure-stdlib unit tests for public hygiene gate, plugin manifests, and 7-runtime README."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_public_hygiene  # noqa: E402


class TestPublicHygiene(unittest.TestCase):
    def test_repository_is_clean(self) -> None:
        result = check_public_hygiene.scan_repository(REPO_ROOT)
        self.assertTrue(result["clean"], result["violations"])
        self.assertGreaterEqual(result["files_scanned"], 15)

    def test_catches_forbidden_hygiene_violations(self) -> None:
        # All synthetic triggers are assembled dynamically so zero forbidden literals live in git blobs.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            em_entity = "&md" + "ash;"
            mac_path = "/" + "Users/alice/project"
            ticket = "SE" + "C-9999"
            fake_secret = "gh" + "p_" + "A" * 24
            turnaround = "48 " + "hours"

            (root / "doc.md").write_text(
                f"Bad line {chr(0x2014)} and {em_entity}\n"
                f"Path: {mac_path}\n"
                f"Ref: {ticket}\n"
                f"Token: {fake_secret}\n"
                f"Promise: delivered in {turnaround}.\n",
                encoding="utf-8",
            )
            (root / "bad_import.py").write_text(
                "import requests\n",
                encoding="utf-8",
            )

            res = check_public_hygiene.scan_repository(root)
            self.assertFalse(res["clean"])
            joined = "\n".join(res["violations"])
            self.assertIn("em_dash_literal", joined)
            self.assertIn("em_dash_entity", joined)
            self.assertIn("local_absolute_path", joined)
            self.assertIn("internal_ticket_id", joined)
            self.assertIn("secret_token_pattern", joined)
            self.assertIn("copy_unauthorized_compliance_claim", joined)
            self.assertIn("non-stdlib import 'requests'", joined)

    def test_readme_contains_all_seven_runtime_snippets(self) -> None:
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        required_snippets = (
            "/plugin marketplace add DreamwareDevelopment/open-dreamware",
            "~/.claude/skills/dreamware-audit",
            "~/.agents/skills/dreamware-audit",
            "~/.gemini/config/skills/dreamware-audit",
            ".cursor/skills/dreamware-audit",
            ".windsurf/skills/dreamware-audit",
            ".cline/skills/dreamware-audit",
            "~/.gemini/skills/dreamware-audit",
            "python3 open-dreamware/skills/dreamware-audit/scripts/audit_site.py --path ./site-export",
        )
        for snippet in required_snippets:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, readme)

    def test_claude_plugin_manifests_and_report_template(self) -> None:
        marketplace = json.loads(
            (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
        )
        plugin = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
        )
        self.assertEqual(marketplace["name"], "open-dreamware")
        self.assertEqual(marketplace["plugins"][0]["name"], "dreamware-audit")
        self.assertEqual(plugin["name"], "dreamware-audit")
        self.assertEqual(plugin["license"], "MIT")

        tpl = (
            REPO_ROOT / "skills" / "dreamware-audit" / "templates" / "audit_report.md"
        ).read_text(encoding="utf-8")
        self.assertIn("## From the makers of this skill", tpl)
        self.assertIn(
            "https://dreamware.agency/?utm_source=dreamware_audit&utm_medium=skill&utm_content=report",
            tpl,
        )
        self.assertNotIn("agent" + "-connect", tpl)


if __name__ == "__main__":
    unittest.main()
