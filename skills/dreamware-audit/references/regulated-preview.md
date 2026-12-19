# Regulated Compliance Static Preview Reference

`dreamware-audit` includes three public static preview profiles selected via
`--profile`:

- `general` (default): Universal marketing-claim and privacy-hygiene preview
  (`packs/general.json` + `packs/static_tags.json`).
- `adviser` (opt-in): Additional static checks for investment adviser pages
  (`packs/adviser_preview.json`).
- `healthcare` (opt-in): Additional static checks for healthcare and patient
  pages (`packs/healthcare_preview.json`).

**Not legal advice.** Automated static HTML checks flag common risk signals for
human and compliance counsel review. They never certify a site as "compliant"
or "non-compliant."

## General Profile (`--profile general`, default)

- **G1-static:** Scans raw `<script src>`, `<img src>`, `<iframe src>`, and
  inline `<script>` blocks against public ad, marketing, analytics, and tag
  manager host signatures, alongside common consent-management platform (CMP)
  markers.
- **G4-static:** Checks for a privacy policy link across audited pages and,
  when a privacy page is present, checks whether detected static tracking
  vendors are mentioned by name.
- **G5-static:** Inspects raw `<form>` elements collecting email or phone
  fields for a nearby privacy link or plain-language consent line.
- **G6-preview:** Flags unnegated guarantee/risk-free claims (with a negation
  window so phrases like "we do not guarantee returns" are not flagged),
  unsourced superlatives (`#1`, `best-rated`, `industry-leading`) lacking a
  nearby source or citation marker, and testimonial cues lacking compensation,
  client-status, or typicality disclosure terms.

## Investment Adviser Preview (`--profile adviser`, opt-in)

Independently authored public heuristics informed by public federal rules:

- [17 CFR 275.206(4)-1 (Investment Adviser Marketing)](https://www.ecfr.gov/current/title-17/chapter-II/part-275/section-275.206(4)-1)
- [17 CFR 275.204-5 (Form CRS Relationship Summary)](https://www.ecfr.gov/current/title-17/chapter-II/part-275/section-275.204-5)

Checks include prohibited return/risk-free return phrasing (negation-aware),
presence of Form ADV / fiduciary / past-performance disclosure cues, Form CRS /
Relationship Summary cues, performance claims lacking net-of-fees or
past-performance language, and third-party rating references lacking criteria
or compensation cues.

## Healthcare Preview (`--profile healthcare`, opt-in)

Independently authored public heuristics informed by public federal guidance:

- [HHS OCR Guidance on Online Tracking Technologies](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/hipaa-online-tracking/index.html)
- [FTC Health Products Compliance Guidance](https://www.ftc.gov/business-guidance/resources/health-products-compliance-guidance)

Checks include advertising/marketing/high-risk analytics scripts embedded in
raw HTML on pages matching patient or clinical health keywords, unsubstantiated
cure/miracle outcome claims (negation-aware), and Notice of Privacy Practices /
HIPAA mention checks.

## What Static HTML Inspection Cannot Observe (`NOT_OBSERVED`)

Because this MIT skill runs without Chromium, Playwright, or Lighthouse:

- **Runtime pre-consent network requests (`runtime_g1_pre_consent_tags`)**
- **Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`) response (`runtime_g2_gpc_signal`)**
- **Consent banner first-screen visibility and reject-button symmetry (`runtime_g3_consent_banner`)**
- **Mobile Lighthouse accessibility scoring (`runtime_g7_lighthouse_a11y`)**
- **Runtime pixel firing inside dynamic or authenticated patient flows (`runtime_i2_health_trackers`)**

These checks stay marked `NOT_OBSERVED` and are excluded from the numeric score
denominator.
