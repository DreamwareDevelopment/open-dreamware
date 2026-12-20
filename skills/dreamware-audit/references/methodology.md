# Audit Methodology: SEO, GEO, and Static Compliance

This reference explains how `dreamware-audit` evaluates sites, separates
evidence layers, and computes risk tiers using Python 3.10+ standard library
tools only.

## 1. Co-Equal Audit Lenses

Every check declares one or more lenses:

- **SEO (`seo_geo`, `seo_compliance`):** Indexability (`noindex`, canonical),
  `robots.txt` crawler rules, `sitemap.xml` validity, title/H1 alignment,
  meta descriptions, server-rendered raw HTML, JSON-LD syntax, and visible
  Offer/pricing markup.
- **GEO (`geo`, `seo_geo`):** Front-loaded quick answers after H1, question H2
  structure, 120-to-400-word standalone sections, dated numeric claims,
  plain-HTML comparison tables, visible FAQs (not hidden inside collapsed
  `<details>`), `sameAs` entity corroboration, `areaServed` metadata, and
  optional user-supplied citation records (`--citations`).
- **Compliance and Copy Hygiene (`compliance`, `compliance_copy`):** Static
  tracking script detection (`G1-static`), privacy link and static vendor
  coverage (`G4-static`), email/phone form consent notices (`G5-static`),
  universal marketing claim previews (`G6-preview`), opt-in regulated static
  previews (`I1-preview` adviser, `I2-preview` healthcare), and browser copy
  hygiene (em-dashes and HTML entities, placeholder leaks, prohibited placement
  guarantees).

## 2. Evidence Layer Separation

Findings and observations carry explicit provenance:

- `observed_html`: Extracted deterministically from raw HTML bytes without
  executing JavaScript.
- `observed_site_file`: Parsed from `robots.txt`, `sitemap.xml`, or `llms.txt`.
  (`llms.txt` is always labeled a provisional, unverified lever.)
- `verified_citation`: Supplied via `--citations` with valid `http`/`https`
  `cited_urls` (for `CITED`) and `verified_by_human: true`. Any unverified row
  is automatically demoted to **Unverified Claims and Observation Gaps**.
- `observed_live_http`: Produced only when `--check-cited-urls` is explicitly
  passed (SSRF-guarded check on verified cited URLs).
- `NOT_OBSERVED`: Checks that require a real browser, Lighthouse, or live
  prompt runs and therefore did not execute.

## 3. Integer Half-Round-Up Scoring and Risk Tiers

`scripts/score.py` computes the 0-to-100 readiness score using integer
arithmetic:

```text
score = (200 * passed_weight + total_weight) // (2 * total_weight)
```

Half values always round up identically across platforms (for example, `62.5`
becomes `63`).

- Only checks with `scored=True` and status `passed` or `failed` enter the
  denominator.
- Checks with status `not_observed` or `not_applicable` are excluded from the
  denominator and listed explicitly in Section 7 of the report.
- Illustrative public default risk tiers:
  - **Low risk:** 85 to 100
  - **Moderate risk:** 65 to 84
  - **Elevated risk:** 40 to 64
  - **High risk:** 0 to 39

Risk tiers are triage indicators only. No automated score establishes legal
compliance. **Not legal advice.**
