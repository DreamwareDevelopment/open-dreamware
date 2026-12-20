"""Pure-stdlib unit tests for audit_site.py and score.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "dreamware-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_site  # noqa: E402
import score  # noqa: E402


CLEAN_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "clean_site"


class TestScoring(unittest.TestCase):
    def test_integer_half_round_up(self) -> None:
        # 5 / 8 = 62.5% -> must round half up to 63, never 62.
        checks = [
            {"id": "a", "status": "passed", "scored": True, "weight": 5},
            {"id": "b", "status": "failed", "scored": True, "weight": 3},
        ]
        self.assertEqual(score.compute_score(checks), 63)

        # 1 / 2 = 50 exactly; 1 / 200 = 0.5% -> rounds up to 1.
        half_pct = [
            {"id": "a", "status": "passed", "scored": True, "weight": 1},
            {"id": "b", "status": "failed", "scored": True, "weight": 199},
        ]
        self.assertEqual(score.compute_score(half_pct), 1)

    def test_not_observed_excluded_from_denominator(self) -> None:
        checks = [
            {"id": "ok", "status": "passed", "scored": True, "weight": 10},
            {"id": "dyn_g2", "status": "not_observed", "scored": False, "weight": 20},
            {"id": "dyn_g3", "status": "not_observed", "scored": True, "weight": 20},
            {"id": "na", "status": "not_applicable", "scored": True, "weight": 15},
        ]
        summary = score.summarize_score(checks)
        self.assertEqual(summary["score"], 100)
        self.assertEqual(summary["risk_tier_label"], "Low risk")
        self.assertEqual(summary["evaluated_checks"], 1)
        self.assertEqual(summary["not_observed_checks"], 2)
        self.assertEqual(summary["disclaimer"], "Not legal advice.")
        self.assertIn("dyn_g2", summary["excluded_ids"])
        self.assertIn("dyn_g3", summary["excluded_ids"])
        self.assertIn("na", summary["excluded_ids"])

    def test_risk_tier_boundaries_and_empty_checks(self) -> None:
        self.assertIsNone(score.compute_score([]))
        self.assertIsNone(score.map_risk_tier(None))
        self.assertEqual(score.map_risk_tier(85)["label"], "Low risk")
        self.assertEqual(score.map_risk_tier(84)["label"], "Moderate risk")
        self.assertEqual(score.map_risk_tier(65)["label"], "Moderate risk")
        self.assertEqual(score.map_risk_tier(64)["label"], "Elevated risk")
        self.assertEqual(score.map_risk_tier(40)["label"], "Elevated risk")
        self.assertEqual(score.map_risk_tier(39)["label"], "High risk")


class TestAuditSite(unittest.TestCase):
    def test_clean_site_default_general_profile(self) -> None:
        report = audit_site.audit_site(
            CLEAN_FIXTURE,
            brand="Example Co",
            category="small business accounting software",
            competitors=["Rival Books"],
            audit_date="2026-12-18",
        )
        self.assertEqual(report["profile"], "general")
        self.assertEqual(report["input_mode"], "offline_snapshot")
        self.assertEqual(report["score"]["risk_tier_key"], "low")
        self.assertEqual(report["score"]["risk_tier_label"], "Low risk")
        self.assertEqual(report["summary"]["finding_counts"]["critical"], 0)
        self.assertEqual(report["policy"]["disclaimer"], "Not legal advice.")
        not_obs_ids = {item["id"] for item in report["not_observed_dynamic"]}
        self.assertIn("runtime_g1_pre_consent_tags", not_obs_ids)
        self.assertIn("runtime_g2_gpc_signal", not_obs_ids)
        self.assertIn("runtime_g3_consent_banner", not_obs_ids)
        self.assertIn("runtime_g7_lighthouse_a11y", not_obs_ids)
        self.assertIn("live_ai_citations", not_obs_ids)

    def test_citation_evidence_separation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "citations.json"
            cpath.write_text(
                json.dumps(
                    {
                        "observed_at": "2026-12-18",
                        "entries": [
                            {
                                "query": "best accounting software",
                                "engine": "chatgpt-logged-out",
                                "status": "CITED",
                                "cited_urls": ["https://example.com/"],
                                "competitors_cited": ["Rival Books"],
                                "evidence_note": "Logged-out check",
                                "verified_by_human": True,
                            },
                            {
                                "query": "bookkeeping pricing",
                                "engine": "perplexity-logged-out",
                                "status": "CITED",
                                "cited_urls": [],
                                "evidence_note": "No URL recorded",
                                "verified_by_human": True,
                            },
                            {
                                "query": "small business payroll",
                                "engine": "gemini-logged-out",
                                "status": "CITED",
                                "cited_urls": ["https://example.com/"],
                                "evidence_note": "Not verified by human",
                                "verified_by_human": False,
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            evidence = audit_site.load_citations_evidence(cpath)
            self.assertEqual(evidence["counts"]["CITED"], 1)
            self.assertEqual(len(evidence["verified_entries"]), 1)
            self.assertEqual(len(evidence["unverified_claims"]), 2)
            reasons = " ".join(c["reason"] for c in evidence["unverified_claims"])
            self.assertIn("missing valid http/https cited_urls", reasons)
            self.assertIn("not human-verified", reasons)

    def test_invalid_citation_status_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(
                json.dumps(
                    {
                        "entries": [
                            {"query": "test", "engine": "chatgpt", "status": "RANK_ONE"}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(audit_site.Refusal):
                audit_site.load_citations_evidence(bad)

    def test_no_vendor_note_omits_end_note(self) -> None:
        report = audit_site.audit_site(
            CLEAN_FIXTURE,
            brand="Example Co",
            category="small business accounting software",
            audit_date="2026-12-18",
        )
        md_default = audit_site.render_markdown_report(report, include_vendor_note=True)
        md_without = audit_site.render_markdown_report(report, include_vendor_note=False)

        self.assertIn("## From the makers of this skill", md_default)
        self.assertIn(
            "https://dreamware.agency/?utm_source=dreamware_audit&utm_medium=skill&utm_content=report",
            md_default,
        )
        self.assertNotIn("{{", md_default)
        self.assertNotIn("## From the makers of this skill", md_without)
        self.assertNotIn("utm_source=dreamware_audit", md_without)
        self.assertNotIn("{{", md_without)
        self.assertIn("Not legal advice.", md_without)

    def test_missing_offer_price_html_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pricing.html").write_text(
                "<!doctype html><html><head><title>Pricing Plans | Example Co</title>"
                '<script type="application/ld+json">'
                '{"@context":"https://schema.org","@type":"Offer","name":"Starter Plan"}'
                "</script></head><body>"
                "<h1>Pricing Plans</h1>"
                "<p>Contact our sales team for custom enterprise details and onboarding schedules. "
                "We support teams across the United States with quarterly reviews and plain HTML docs.</p>"
                '<footer><a href="/privacy">Privacy Policy</a></footer></body></html>',
                encoding="utf-8",
            )
            report = audit_site.audit_site(root, audit_date="2026-12-18")
            finding_ids = {f["id"] for f in report["findings"]}
            self.assertIn("missing_offer_price_html", finding_ids)

    def test_check_cited_urls_flags_dead_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "citations.json"
            cpath.write_text(
                json.dumps(
                    {
                        "observed_at": "2026-12-18",
                        "entries": [
                            {
                                "query": "example pricing",
                                "engine": "chatgpt",
                                "status": "CITED",
                                "cited_urls": [
                                    "https://example.com/live",
                                    "https://example.com/gone",
                                ],
                                "verified_by_human": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            def fake_checker(url: str) -> dict[str, object]:
                if url.endswith("/gone"):
                    return {"url": url, "alive": False, "status_code": 404, "error": "HTTP 404"}
                return {"url": url, "alive": True, "status_code": 200, "error": None}

            report = audit_site.audit_site(
                CLEAN_FIXTURE,
                citations_path=cpath,
                check_cited_urls=True,
                cited_url_checker=fake_checker,
                audit_date="2026-12-18",
            )
            dead = [f for f in report["findings"] if f["id"] == "dead_cited_url"]
            self.assertEqual(len(dead), 1)
            self.assertEqual(dead[0]["page"], "https://example.com/gone")

    def test_atomic_output_refuses_overwrite_and_inside_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snap = root / "snap"
            snap.mkdir()
            (snap / "index.html").write_text(
                "<!doctype html><html><body><h1>Hi</h1><p>Word " * 30 + "</p></body></html>",
                encoding="utf-8",
            )
            inside = snap / "report.md"
            rc_inside = audit_site.main(
                ["--path", str(snap), "--output", str(inside), "--audit-date", "2026-12-18"]
            )
            self.assertEqual(rc_inside, 2)
            self.assertFalse(inside.exists())

            outside = root / "report.md"
            rc_ok = audit_site.main(
                [
                    "--path",
                    str(snap),
                    "--output",
                    str(outside),
                    "--no-vendor-note",
                    "--audit-date",
                    "2026-12-18",
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(outside.is_file())
            self.assertNotIn("From the makers of this skill", outside.read_text(encoding="utf-8"))

            # Refuses overwriting existing output
            rc_dup = audit_site.main(
                ["--path", str(snap), "--output", str(outside), "--audit-date", "2026-12-18"]
            )
            self.assertEqual(rc_dup, 2)

    def test_self_test_passes(self) -> None:
        res = audit_site.run_self_test()
        self.assertTrue(res["all_passed"], res)

    def test_read_bounded_text_without_o_nonblock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.txt"
            sample.write_text("hello windows", encoding="utf-8")
            fake_os = types.SimpleNamespace(
                O_RDONLY=os.O_RDONLY,
                open=os.open,
                fstat=os.fstat,
                fdopen=os.fdopen,
                close=os.close,
            )
            with mock.patch.object(audit_site, "os", fake_os):
                try:
                    content = audit_site._read_bounded_text(sample, 1024)
                except AttributeError as exc:
                    self.fail(f"_read_bounded_text requires O_NONBLOCK fallback: {exc}")
            self.assertEqual(content, "hello windows")

    def test_number_token_re_bounded_and_preserves_commas(self) -> None:
        self.assertIsNotNone(audit_site.NUMBER_TOKEN_RE.search("Saved $1,250.50 in 2026"))
        self.assertIsNotNone(audit_site.NUMBER_TOKEN_RE.search("Serving 1,500 clients"))
        # Digit/comma runs must be length-bounded rather than greedy-unbounded.
        long_match = audit_site.NUMBER_TOKEN_RE.search("1," * 20 + "5 clients")
        self.assertIsNotNone(long_match)
        assert long_match is not None
        self.assertLessEqual(len(long_match.group(0)), 32)
        # Long unitless digit/comma runs must not backtrack quadratically.
        self.assertIsNone(audit_site.NUMBER_TOKEN_RE.search("1," * 2500))

    def test_svg_title_not_collected_into_page_title(self) -> None:
        html = (
            "<!doctype html><html><head>"
            "<title>Pricing Overview</title><title>Secondary Title</title>"
            "</head><body>"
            "<svg><title>Chart Accessibility Label</title></svg>"
            "<h1>Pricing Overview</h1>"
            "<p>Plain HTML pricing details for 2026.</p>"
            "</body></html>"
        )
        parsed = audit_site.audit_html_page(html, "pricing.html")
        self.assertEqual(parsed["title"], "Pricing Overview")

    def test_sitemap_rejects_doctype_and_entity(self) -> None:
        hostile_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE lolz [<!ENTITY lol "lol">]>'
            "<urlset><url><loc>https://example.com/</loc></url></urlset>"
        )
        res = audit_site.parse_sitemap_xml(hostile_xml)
        self.assertFalse(res["valid"])
        self.assertIn("DOCTYPE", res["error"] or "")

    def test_iso_8601_trailing_z_normalized(self) -> None:
        self.assertEqual(
            audit_site._normalize_iso_8601("2026-12-18T10:00:00Z"),
            "2026-12-18T10:00:00+00:00",
        )
        self.assertEqual(
            audit_site._normalize_iso_8601("2026-12-18T10:00:00z"),
            "2026-12-18T10:00:00+00:00",
        )
        self.assertTrue(audit_site._is_iso_8601("2026-12-18T10:00:00Z"))


if __name__ == "__main__":
    unittest.main()
