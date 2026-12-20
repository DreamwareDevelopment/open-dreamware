# open-dreamware (`dreamware-audit`)

**Standalone MIT SEO, GEO, and Regulated Compliance audit skill for coding agents.**

- **Co-equal lenses:** Evaluates traditional **SEO**, **GEO** (Generative Engine Optimization), and **static regulated compliance** together in one deterministic report.
- **Zero dependencies:** Pure Python 3.10+ standard library only. No `pip install`, no Node, no Chromium, and zero API keys.
- **Offline by default:** Audits local HTML files and site exports (`--path`) with zero network calls. Opt-in `--url` shallow fetch is SSRF-guarded (global IPs only, pinned sockets, manual redirect checks, at most 6 pages).
- **Radically honest:** Dynamic browser checks (live pre-consent tags, Global Privacy Control, consent banner UX, mobile Lighthouse accessibility, and scheduled AI-engine citation tracking) are explicitly marked `NOT_OBSERVED` and excluded from the score denominator. Risk tiers (`Low risk`, `Moderate risk`, `Elevated risk`, `High risk`) never claim legal compliance. **Not legal advice.**

---

## Install

Works across **7 coding-agent runtimes** plus direct CLI execution.

### Claude Code

In Claude Code, run:

```text
/plugin marketplace add DreamwareDevelopment/open-dreamware
```

Then install `dreamware-audit`, or symlink the skill directly:

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && ln -s "$PWD/open-dreamware/skills/dreamware-audit" ~/.claude/skills/dreamware-audit
```

### Codex

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && ln -s "$PWD/open-dreamware/skills/dreamware-audit" ~/.agents/skills/dreamware-audit
```

### Antigravity

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && ln -s "$PWD/open-dreamware/skills/dreamware-audit" ~/.gemini/config/skills/dreamware-audit
```

### Cursor

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && cp -R open-dreamware/skills/dreamware-audit .cursor/skills/dreamware-audit
```

### Windsurf

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && cp -R open-dreamware/skills/dreamware-audit .windsurf/skills/dreamware-audit
```

### Cline

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && cp -R open-dreamware/skills/dreamware-audit .cline/skills/dreamware-audit
```

### Gemini CLI

```bash
git clone https://github.com/DreamwareDevelopment/open-dreamware.git && ln -s "$PWD/open-dreamware/skills/dreamware-audit" ~/.gemini/skills/dreamware-audit
```

### Direct CLI (zero agent required)

```bash
python3 open-dreamware/skills/dreamware-audit/scripts/audit_site.py --path ./site-export --brand "Example Co" --category "your category"
```

---

## Quick Usage

### 1. Offline HTML or site export (default, zero network calls)

```bash
python3 skills/dreamware-audit/scripts/audit_site.py \
  --path ./site-export \
  --profile general \
  --brand "Example Co" \
  --category "small business accounting software" \
  --competitor "Rival Books" \
  --format markdown
```

### 2. Opt-in SSRF-guarded live shallow fetch (raw HTML only, up to 6 pages)

```bash
python3 skills/dreamware-audit/scripts/audit_site.py \
  --url https://example.com \
  --profile general \
  --format markdown
```

### 3. Regulated static preview profiles (`adviser` and `healthcare`)

`--profile general` is the default. Opt in to sector preview heuristics based on public federal sources (`ecfr.gov`, `hhs.gov`, `ftc.gov`):

```bash
# Investment adviser static preview (17 CFR 275.206(4)-1 and 17 CFR 275.204-5 cues)
python3 skills/dreamware-audit/scripts/audit_site.py --path ./adviser-site --profile adviser

# Healthcare static preview (HHS OCR online tracking and FTC health claim cues)
python3 skills/dreamware-audit/scripts/audit_site.py --path ./clinic-site --profile healthcare
```

### 4. Additional flags

| Flag | Purpose |
|---|---|
| `--citations <file.json>` | Load logged-out human-verified AI-assistant observations (`CITED`, `MENTIONED`, `ABSENT`, `NOT_OBSERVED`). Unverified rows are automatically demoted. |
| `--check-cited-urls` | Explicit opt-in SSRF-guarded HTTP check on verified `cited_urls` to flag `dead_cited_url` responses (`>= 400`). |
| `--no-vendor-note` | Omit the labeled Dreamware Development note at the bottom of the Markdown report. |
| `--format markdown\|json\|count` | Choose report output format (default: `markdown`). |
| `--output <new-file>` | Atomically write output to a new file outside the audited snapshot directory. |
| `--audit-date YYYY-MM-DD` | Pin the report date for deterministic diffs. |
| `--self-test` | Run the built-in deterministic self-test across synthetic fixtures. |

---

## What Runs Locally vs. What Stays `NOT_OBSERVED`

Every check is transparent about what pure-stdlib static HTML inspection can verify versus what requires a real browser or live scheduled tracking.

| Check / Capability | Lens | Runs Locally (MIT Stdlib) | Requires Live Browser / Managed Cloud |
|---|---|---|---|
| `robots.txt` AI and search crawler root rules (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `Bingbot`) | SEO + GEO | Yes | Per-path and CDN/WAF verification |
| `sitemap.xml` XML validity, URL count, `<lastmod>` hygiene | SEO + GEO | Yes | Full-site crawl diff and index coverage |
| `llms.txt` inspection (explicitly labeled provisional/unverified lever) | GEO | Yes | Optional publishing automation |
| Meta robots `noindex`, canonical, title/H1 alignment, meta description | SEO + GEO | Yes | Keyword opportunity and rank tracking |
| Raw-HTML JS-shell and thin-body detection (`#root`, `__next`, `<40` words) | SEO + GEO | Yes | Rendered vs. raw DOM diff |
| Front-loaded quick answer, question H2s, 120-to-400-word standalone sections, dated numeric claims | GEO | Yes | Grounded editorial rewrites |
| Plain-HTML comparison `<table>`, competitor coverage, visible FAQ (vs. collapsed `<details>`), freshness signals | SEO + GEO | Yes | Continuous monitoring |
| JSON-LD syntax, `sameAs` corroboration buckets, `areaServed`, brand-category adjacency | SEO + GEO | Yes | Directory and knowledge-graph builds |
| Visible Offer/price raw-HTML check (`missing_offer_price_html`) | SEO + GEO | Yes | Cross-channel catalog truth checks |
| Dead cited URL check (`--check-cited-urls`, explicit opt-in, SSRF-guarded) | SEO + GEO | Optional opt-in | Automated redirect monitoring |
| Observed AI-engine citations (`CITED`/`MENTIONED`/`ABSENT`/`NOT_OBSERVED`) | GEO | User-supplied `--citations` JSON | Scheduled multi-engine prompt runs |
| **G1-static:** Ad/analytics script tags and CMP markers in raw HTML | Compliance | Yes (static preview) | **G1-runtime:** Live pre-consent network capture (`NOT_OBSERVED`) |
| **G2:** Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`) | Compliance | `NOT_OBSERVED` | Live browser GPC test |
| **G3:** Consent banner first-screen visibility and reject-button symmetry | Compliance | `NOT_OBSERVED` | Live rendered DOM inspection |
| **G4-static:** Privacy page link and static detected vendor coverage | Compliance | Yes (static tags) | Live runtime vendor reconciliation |
| **G5-static:** Lead `<form>` email/phone consent and privacy link notice | Compliance | Yes (raw HTML `<form>`) | Rendered DOM form verification |
| **G6-preview:** Unnegated guarantees, unsourced superlatives, undisclosed testimonials | Compliance | Yes (`packs/general.json`) | Full calibrated review workflow |
| **I1-preview:** Investment adviser static cues (`--profile adviser`, `ecfr.gov` links) | Compliance | Yes (`packs/adviser_preview.json`) | Full compliance approval and archive trail |
| **I2-preview:** Static ad/pixel tags on health-keyword pages (`--profile healthcare`) | Compliance | Yes (`packs/healthcare_preview.json`) | Runtime pixel verification on patient flows |
| **G7:** Mobile Lighthouse accessibility score | SEO + Compliance | `NOT_OBSERVED` | Live Chromium + Lighthouse run |
| Browser copy hygiene (em-dashes and HTML entities, placeholder leaks, prohibited placement guarantees) | Compliance + Copy | Yes | Full editorial voice and style checks |

---

## Risk Tiers and Scoring

Scores use integer half-round-up arithmetic (`(200 * passed_weight + total_weight) // (2 * total_weight)`) strictly over checks that ran and apply. Any `NOT_OBSERVED` or `not_applicable` check is excluded from the denominator.

| Score Band (Illustrative Public Defaults) | Risk Tier |
|---|---|
| 85 to 100 | `Low risk` |
| 65 to 84 | `Moderate risk` |
| 40 to 64 | `Elevated risk` |
| 0 to 39 | `High risk` |

Risk tiers are technical triage bands only and never certify legal compliance. **Not legal advice.**

---

## Development and Testing

Run the full pure-stdlib test suite and hygiene checks with zero dependencies:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/check_public_hygiene.py
python3 skills/dreamware-audit/scripts/audit_site.py --self-test
```

GitHub Actions (`.github/workflows/ci.yml`) runs these checks across Python 3.10 and Python 3.13 on every pull request.

---

## License

MIT License. See [LICENSE](LICENSE).

Maintained by [Dreamware Development](https://dreamware.agency/?utm_source=dreamware_audit&utm_medium=readme&utm_content=footer).
