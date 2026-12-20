"""Pure-stdlib unit tests for static_checks.py (G1/G4/G5/G6, copy hygiene, adviser, healthcare)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "dreamware-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import static_checks  # noqa: E402


def _page(page: str, html: str, body_text: str, title: str = "", schema_types: list[str] | None = None) -> dict[str, object]:
    return {
        "page": page,
        "html": html,
        "body_text": body_text,
        "title": title,
        "headings": [],
        "schema_types": schema_types or [],
    }


class TestStaticChecks(unittest.TestCase):
    def test_g1_static_tracker_detection(self) -> None:
        html = (
            "<html><head>"
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            '<script src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script>'
            '<script>fbq("init", "12345");</script>'
            "</head><body><p>Welcome.</p><a href='/privacy'>Privacy Policy</a></body></html>"
        )
        res = static_checks.run_static_compliance_suite(
            [_page("index.html", html, "Welcome. Privacy Policy")],
            profile="general",
        )
        vendor_keys = {v["key"] for v in res["detected_vendors"]}
        self.assertIn("meta", vendor_keys)
        self.assertIn("google_analytics", vendor_keys)
        finding_ids = {f["id"] for f in res["findings"]}
        self.assertIn("static_tracker_pre_consent", finding_ids)

    def test_g4_static_privacy_vendor_coverage(self) -> None:
        home_html = (
            "<html><head>"
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            "</head><body><a href='/privacy.html'>Privacy Policy</a></body></html>"
        )
        privacy_missing = "<html><body><h1>Privacy Policy</h1><p>We respect privacy.</p></body></html>"
        res_missing = static_checks.run_static_compliance_suite(
            [
                _page("index.html", home_html, "Privacy Policy"),
                _page("privacy.html", privacy_missing, "Privacy Policy We respect privacy.", title="Privacy Policy"),
            ],
            profile="general",
        )
        self.assertIn("Meta", res_missing["unmentioned_static_vendors"])
        self.assertIn(
            "privacy_policy_missing_static_vendor",
            {f["id"] for f in res_missing["findings"]},
        )

        privacy_named = "<html><body><h1>Privacy Policy</h1><p>We use Meta pixel analytics.</p></body></html>"
        res_named = static_checks.run_static_compliance_suite(
            [
                _page("index.html", home_html, "Privacy Policy"),
                _page("privacy.html", privacy_named, "Privacy Policy We use Meta pixel analytics.", title="Privacy Policy"),
            ],
            profile="general",
        )
        self.assertEqual(res_named["unmentioned_static_vendors"], [])
        self.assertNotIn(
            "privacy_policy_missing_static_vendor",
            {f["id"] for f in res_named["findings"]},
        )

    def test_g5_static_form_consent(self) -> None:
        bad_form = (
            "<html><body><form action='/lead'>"
            '<input type="email" name="email"><button>Send</button>'
            "</form><a href='/privacy'>Privacy</a></body></html>"
        )
        res_bad = static_checks.run_static_compliance_suite(
            [_page("contact.html", bad_form, "Send Privacy")],
            profile="general",
        )
        self.assertEqual(res_bad["contact_forms_missing_consent"], 1)
        self.assertIn(
            "form_missing_consent_or_privacy_link",
            {f["id"] for f in res_bad["findings"]},
        )

        good_form = (
            "<html><body><form action='/lead'>"
            '<input type="email" name="email">'
            '<p>By submitting, you agree to our <a href="/privacy">Privacy Policy</a>.</p>'
            "</form></body></html>"
        )
        res_good = static_checks.run_static_compliance_suite(
            [_page("contact.html", good_form, "By submitting, you agree to our Privacy Policy.")],
            profile="general",
        )
        self.assertEqual(res_good["contact_forms_missing_consent"], 0)
        self.assertNotIn(
            "form_missing_consent_or_privacy_link",
            {f["id"] for f in res_good["findings"]},
        )

    def test_negation_window_prevents_false_positives(self) -> None:
        safe_body = (
            "We do not guarantee investment returns and we never promise #1 in ChatGPT. "
            "There are no risk-free portfolios. "
            "Ranked industry-leading according to the 2026 Industry Survey."
        )
        res_safe = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", safe_body)],
            profile="general",
        )
        safe_ids = {f["id"] for f in res_safe["findings"]}
        self.assertNotIn("unnegated_guarantee_claim", safe_ids)
        self.assertNotIn("prohibited_placement_guarantee", safe_ids)
        self.assertNotIn("unsourced_superlative_claim", safe_ids)

        risky_body = (
            "We do not charge hidden fees, and we guarantee results with a risk-free plan. "
            "We are #1 financial advisor and guarantee #1 in ChatGPT."
        )
        res_risky = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", risky_body)],
            profile="general",
        )
        risky_ids = {f["id"] for f in res_risky["findings"]}
        self.assertIn("unnegated_guarantee_claim", risky_ids)
        self.assertIn("prohibited_placement_guarantee", risky_ids)
        self.assertIn("unsourced_superlative_claim", risky_ids)

    def test_em_dash_entity_detection(self) -> None:
        general_pack = static_checks.load_pack("general")
        # Construct entity strings dynamically so no forbidden literal appears in repo blobs.
        named_entity = "&md" + "ash;"
        dec_entity = "&#82" + "12;"
        hex_entity = "&#x20" + "14;"
        html = f"<html><body><p>Alpha {named_entity} Beta {dec_entity} Gamma {hex_entity} Delta</p></body></html>"
        # Pass body text without literal char to ensure raw HTML entity scanner alone catches all 3.
        copy_info = static_checks.detect_browser_copy_issues(html, "Alpha Beta Gamma Delta", general_pack)
        self.assertEqual(copy_info["em_dash_entity_count"], 3)
        self.assertEqual(copy_info["em_dash_total_count"], 3)

        # Literal Unicode em-dash in body text also detected.
        literal_body = f"Alpha {chr(0x2014)} Beta"
        copy_lit = static_checks.detect_browser_copy_issues("<p>x</p>", literal_body, general_pack)
        self.assertEqual(copy_lit["em_dash_literal_count"], 1)
        self.assertEqual(copy_lit["em_dash_total_count"], 1)

    def test_adviser_profile_i1_preview(self) -> None:
        risky = (
            "Our fund delivered 18.5% annualized returns and Barron's Top wealth recognition. "
            "Enjoy guaranteed investment returns today."
        )
        res = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", risky)],
            profile="adviser",
        )
        ids = {f["id"] for f in res["findings"]}
        self.assertIn("adviser_prohibited_return_claim", ids)
        self.assertIn("adviser_missing_disclosure_cue", ids)
        self.assertIn("adviser_missing_form_crs_link", ids)
        self.assertIn("adviser_performance_disclosure_gap", ids)
        self.assertIn("adviser_rating_disclosure_gap", ids)

        clean_html = (
            "<html><body>"
            '<a href="/privacy">Privacy Policy</a>'
            '<a href="/form-crs.pdf">Form CRS Relationship Summary</a>'
            "</body></html>"
        )
        clean_body = (
            "Example Wealth is an SEC-registered investment adviser. Disclosures appear in Form ADV "
            "and Form CRS. We do not guarantee investment returns. Past performance is not indicative "
            "of future results and figures are shown net of fees."
        )
        res_clean = static_checks.run_static_compliance_suite(
            [_page("index.html", clean_html, clean_body)],
            profile="adviser",
        )
        clean_ids = {f["id"] for f in res_clean["findings"]}
        self.assertNotIn("adviser_prohibited_return_claim", clean_ids)
        self.assertNotIn("adviser_missing_disclosure_cue", clean_ids)
        self.assertNotIn("adviser_missing_form_crs_link", clean_ids)

    def test_healthcare_profile_i2_preview(self) -> None:
        html = (
            "<html><head>"
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            "</head><body><a href='/privacy'>Privacy</a></body></html>"
        )
        body = (
            "Book a new patient appointment at our cardiology clinic for treatment and diagnosis. "
            "Our miracle cure is 100% effective."
        )
        res = static_checks.run_static_compliance_suite(
            [_page("patients.html", html, body)],
            profile="healthcare",
        )
        ids = {f["id"] for f in res["findings"]}
        self.assertIn("healthcare_tracker_on_health_page", ids)
        self.assertIn("healthcare_unsubstantiated_claim", ids)
        self.assertIn("healthcare_missing_privacy_notice", ids)

    def test_malformed_resource_url_does_not_abort_audit(self) -> None:
        try:
            norm = static_checks._normalize_resource_url("//[")
        except ValueError as exc:
            self.fail(f"_normalize_resource_url raised ValueError on malformed src: {exc}")
        self.assertEqual(norm, "")

        pack = static_checks.load_pack("static_tags")
        html = (
            '<html><head><script src="//["></script>'
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            "</head><body><p>Hello</p></body></html>"
        )
        tag_info = static_checks.detect_static_tags_and_cmps(html, pack)
        self.assertEqual([v["key"] for v in tag_info["vendors"]], ["meta"])

    def test_script_style_stripper_handles_unclosed_and_closed_blocks(self) -> None:
        general_pack = static_checks.load_pack("general")
        named_entity = "&md" + "ash;"
        dec_entity = "&#82" + "12;"
        html = (
            f"<html><head><script>var x = '{named_entity}';</script>"
            f"<style>/* {dec_entity} */</style></head>"
            f"<body><p>Visible {named_entity} dash</p></body></html>"
        )
        copy_info = static_checks.detect_browser_copy_issues(html, "Visible dash", general_pack)
        self.assertEqual(copy_info["em_dash_entity_count"], 1)

        # Many unclosed <script> openers must complete linearly without hanging.
        unclosed_html = "<script>" * 2000 + f"<p>Visible {named_entity} text</p>"
        copy_unclosed = static_checks.detect_browser_copy_issues(
            unclosed_html, "Visible text", general_pack
        )
        self.assertEqual(copy_unclosed["em_dash_entity_count"], 1)

    def test_disclosure_terms_require_word_boundaries(self) -> None:
        # Substrings: "updated" contains "date", "rapid" contains "paid", "candidate" contains "date".
        adviser_body = (
            "Barron's Top financial adviser recognition. "
            "Page updated today with rapid onboarding and candidate review."
        )
        res_adv = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", adviser_body)],
            profile="adviser",
        )
        self.assertIn("adviser_rating_disclosure_gap", {f["id"] for f in res_adv["findings"]})

        # Actual whole-word disclosure satisfies the rating disclosure check.
        adviser_disclosed = (
            "Barron's Top financial adviser recognition. "
            "Award criteria and methodology are described below."
        )
        res_adv_ok = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", adviser_disclosed)],
            profile="adviser",
        )
        self.assertNotIn("adviser_rating_disclosure_gap", {f["id"] for f in res_adv_ok["findings"]})

        # Testimonial disclosure: "rapid" must not match "paid".
        testimonial_body = "Client Reviews: Rapid onboarding and responsive support."
        res_gen = static_checks.run_static_compliance_suite(
            [_page("index.html", "<html><body><a href='/privacy'>Privacy</a></body></html>", testimonial_body)],
            profile="general",
        )
        self.assertIn("undisclosed_testimonial_preview", {f["id"] for f in res_gen["findings"]})

    def test_g4_privacy_vendor_coverage_rejects_substrings_and_shared_parents(self) -> None:
        home_html = (
            "<html><head>"
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            '<script src="https://static.ads-twitter.com/uwt.js"></script>'
            '<script src="https://www.googleadservices.com/pagead/conversion.js"></script>'
            '<script src="https://www.clarity.ms/tag/abc123"></script>'
            "</head><body><a href='/privacy.html'>Privacy Policy</a></body></html>"
        )
        # Contains substrings "meta" (metadata), "x" (example), "clarity" (for clarity),
        # and parent names "Google" and "Microsoft", without disclosing the actual trackers.
        privacy_text = (
            "Privacy Policy. We process metadata for example clarity using Google Fonts "
            "and Microsoft Office documents."
        )
        res = static_checks.run_static_compliance_suite(
            [
                _page("index.html", home_html, "Privacy Policy"),
                _page("privacy.html", f"<html><body><p>{privacy_text}</p></body></html>", privacy_text, title="Privacy Policy"),
            ],
            profile="general",
        )
        unmentioned = set(res["unmentioned_static_vendors"])
        self.assertTrue({"Meta", "X Corp", "Google Ads", "Microsoft Clarity"}.issubset(unmentioned))
        self.assertIn("privacy_policy_missing_static_vendor", {f["id"] for f in res["findings"]})

        # Shared parent aliases in a custom pack must not count as vendor disclosure.
        self.assertFalse(
            static_checks._vendor_disclosed_in_privacy(
                {"names": ["Google Ads", "Google"]},
                "we use google fonts on this site",
                shared_aliases={"google"},
            )
        )


if __name__ == "__main__":
    unittest.main()
