# Browser Copy Hygiene Reference

`dreamware-audit` checks browser-rendered HTML copy for a focused set of
deterministic quality and compliance rules:

1. **No em-dashes or em-dash HTML entities in user-facing browser copy:**
   Flags both literal Unicode em-dash characters and HTML character entities
   in rendered HTML outside `<script>` and `<style>` blocks. Replace contextually
   with a colon, period, comma, or parentheses (or middot for title separators).
2. **No template placeholder leaks:** Flags common unreplaced placeholders
   (such as bracketed name tokens, merge fields, placeholder Latin copy, or
   unresolved status markers) appearing in visible page copy.
3. **No prohibited AI or search placement guarantees:** Flags unnegated claims
   promising `#1 in ChatGPT`, guaranteed AI Overview placement, or guaranteed
   first-page rankings overnight. Negated policy statements (for example,
   "We do not guarantee #1 search placements") are preserved cleanly.
4. **Honest risk framing and American English:** Generated audit reports use
   American English, avoid false urgency or scarcity phrases, avoid unapproved
   compliance or turnaround promises, report risk tiers (`Low risk`,
   `Moderate risk`, `Elevated risk`, `High risk`), and state `"Not legal advice."`.

Scope note: Copy hygiene checks apply to browser-rendered user-facing prose,
headings, labels, and generated reports, not to code comments, log strings, or
internal identifiers.
