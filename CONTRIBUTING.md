# Contributing to open-dreamware

Contributions are welcome! Please keep every pull request aligned with the core
design constraints of this repository:

## Core Requirements

1. **Python 3.10+ standard library only:** Do not add third-party Python or Node
   runtime dependencies (`pip`, `npm`, Playwright, or API SDKs). Keep imports strictly
   within the Python 3.10 standard library (`scripts/check_public_hygiene.py` enforces
   this in CI).
2. **Zero API keys and offline-first:** All deterministic checks must run cleanly
   offline on local HTML snapshots (`--path`). Any optional network check must remain
   explicitly opt-in and pass through `site_fetch.py` SSRF guards.
3. **Synthetic fixtures only:** Never commit real customer HTML, personal contact
   information, secrets, or local filesystem paths. Use synthetic HTML fixtures under
   `tests/fixtures/`.
4. **Public copy hygiene:** Keep user-facing documentation, skill files, and report
   templates in American English with zero em-dashes or em-dash HTML entities, zero
   template placeholders, zero false urgency phrases, and zero legal-compliance
   guarantees. Always preserve risk-tier framing and `"Not legal advice."`.
5. **Deterministic stdlib tests:** Add or update `unittest` coverage under `tests/`
   for every behavioral change.

## Local Verification

Run these commands before opening a pull request:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 scripts/check_public_hygiene.py
python3 skills/dreamware-audit/scripts/audit_site.py --self-test
```

All three checks run in GitHub Actions across Python 3.10 and Python 3.13.
