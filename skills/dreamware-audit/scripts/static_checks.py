#!/usr/bin/env python3
"""Pure-stdlib static compliance, copy-hygiene, and offer-price checks.

Loads public preview packs from `packs/*.json` and runs deterministic static
HTML checks without executing JavaScript or making network calls.
Runtime browser checks (live pre-consent tags, Global Privacy Control,
interactive consent banners, Lighthouse accessibility) are emitted explicitly
as `not_observed` so `score.py` excludes them from the denominator.

Not legal advice.
"""

from __future__ import annotations

from html.parser import HTMLParser
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse


VALID_PROFILES = ("general", "adviser", "healthcare")

EM_DASH_CHAR = chr(0x2014)
EM_DASH_ENTITY_RE = re.compile(
    r"(?:" + "&md" + "ash;|" + "&#82" + "12;|" + "&#x0*20" + "14;)",
    re.IGNORECASE,
)

class _ScriptStyleStripper:
    """Linear-time stripper for `<script>...</script>` and `<style>...</style>` blocks.

    Once an opener has no closing tag anywhere in the remaining document, no
    subsequent opener of the same tag can have one either, preventing O(n^2)
    rescanning on malformed HTML with many unclosed openers.
    """

    _OPEN = re.compile(r"<(script|style)\b[^>]{0,4096}>", re.IGNORECASE)
    _CLOSE = {
        "script": re.compile(r"</script\s*>", re.IGNORECASE),
        "style": re.compile(r"</style\s*>", re.IGNORECASE),
    }

    def sub(self, repl: str, text: str) -> str:
        out: list[str] = []
        last = 0
        pos = 0
        unclosed: set[str] = set()
        while (opener := self._OPEN.search(text, pos)) is not None:
            tag = opener.group(1).lower()
            if tag in unclosed:
                pos = opener.end()
                continue
            closer = self._CLOSE[tag].search(text, opener.end())
            if closer is None:
                unclosed.add(tag)
                pos = opener.end()
                continue
            out.append(text[last : opener.start()])
            out.append(repl)
            last = pos = closer.end()
        out.append(text[last:])
        return "".join(out)


SCRIPT_STYLE_BLOCK_RE = _ScriptStyleStripper()

NEGATION_CUE_RE = re.compile(
    r"\b(?:no|not|never|cannot|can't|can\s+not|won't|don't|without|avoid|"
    r"prohibit(?:ed|s)?|forbid(?:den|s)?|do\s+not|does\s+not|doesn't|isn't|is\s+not|zero)\b",
    re.IGNORECASE,
)
NEGATED_CLAIM_PREFIX_RE = re.compile(
    r"[ \t]+(?:(?:ever|longer)[ \t]+)?"
    r"(?:(?!(?:only|merely|solely|simply|exclusively|purely|mainly|primarily|chiefly"
    r"|mostly|largely|principally|predominantly)\b)[a-z]+ly[ \t]+)?"
    r"(?:(?:offer|provide|promise|advertise|claim|make|have|deliver)[ \t]+)?"
    r"(?:(?:any|a|an|the)[ \t]+)?",
    re.IGNORECASE,
)
NEGATED_COORDINATION_RE = re.compile(
    r"\s+(?:guarantee|offer|provide|promise)\s+"
    r"(?:(?!\b(?:and|or|but|however|yet|instead|so)\b)[^.!?,;\n]){1,80}\bor\s+",
    re.IGNORECASE,
)
NOUN_CLAIM_RE = re.compile(
    r"(?:guaranteed|risk[- ]free|zero[- ]risk|assured|best|#\s?1)\b", re.IGNORECASE
)
CLAIM_RESTART_RE = re.compile(
    r"[,;]|\b(?:and|or|but|however|yet|instead|so)\b", re.IGNORECASE
)

PROHIBITED_PLACEMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "guaranteed_ai_placement",
        re.compile(
            r"\b(?:guarantee[ds]?|100%\s+guarantee)\b[^.!?\n]{0,60}\b"
            r"(?:#\s?1|number\s+one|top\s+(?:spot|placement|ranking|result)|"
            r"first\s+page|chatgpt|perplexity|claude|gemini|ai\s+overview|"
            r"ai\s+citation|citations?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "guaranteed_rank_claim",
        re.compile(
            r"\b(?:rank\s+#\s?1|get\s+#\s?1|put\s+you\s+#\s?1)\b[^.!?\n]{0,50}\b"
            r"(?:guaranteed|in\s+chatgpt|in\s+google\s+ai|in\s+perplexity|"
            r"overnight|in\s+24\s+hours)\b",
            re.IGNORECASE,
        ),
    ),
)

PRICING_PAGE_HINT_RE = re.compile(
    r"\b(?:pricing|plans?|fees?|packages?|cost|rates?|tuition|retainer)\b",
    re.IGNORECASE,
)
OFFER_SCHEMA_TYPES = frozenset(
    {"Offer", "AggregateOffer", "Product", "Service", "PriceSpecification"}
)
VISIBLE_PRICE_RE = re.compile(
    r"(?:[$€£]\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*/\s*(?:mo|month|yr|year|hr|hour))?|"
    r"\b\d+(?:\.\d+)?%\s*(?:aum|fee|annual(?:ly)?|commission)|"
    r"\bfree\s+(?:tier|plan|trial|consultation)\b)",
    re.IGNORECASE,
)

EMAIL_PHONE_FIELD_RE = re.compile(r"\b(?:e-?mail|phone|tel|mobile|cell)\b", re.IGNORECASE)
PRIVACY_LINK_RE = re.compile(r"privacy", re.IGNORECASE)


def default_packs_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "packs"


def load_pack(name: str, packs_dir: Path | None = None) -> dict[str, Any]:
    """Load a bundled JSON pack from `packs/<name>.json`."""
    base = packs_dir or default_packs_dir()
    path = base / f"{name}.json"
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Pack {name} must be a JSON object.")
    return data


def _normalize_space(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _has_any_term_boundary(text: str, terms: list[str]) -> bool:
    """Return True when any term appears in text at alphanumeric boundaries."""
    for term in terms:
        cleaned = str(term).strip()
        if not cleaned:
            continue
        if re.search(
            rf"(?<![A-Za-z0-9]){re.escape(cleaned)}(?![A-Za-z0-9])",
            text,
            re.IGNORECASE,
        ):
            return True
    return False


def _shared_vendor_aliases(static_tags_pack: dict[str, Any]) -> set[str]:
    """Return lowercased vendor aliases shared across multiple pack entries."""
    counts: dict[str, int] = {}
    for vendor in static_tags_pack.get("vendors", []):
        seen_for_vendor: set[str] = set()
        for raw_name in vendor.get("names", []):
            key = str(raw_name).strip().lower()
            if key and key not in seen_for_vendor:
                seen_for_vendor.add(key)
                counts[key] = counts.get(key, 0) + 1
    return {alias for alias, count in counts.items() if count > 1}


def _vendor_disclosed_in_privacy(
    vendor: dict[str, Any],
    privacy_text: str,
    shared_aliases: set[str],
) -> bool:
    """Check whether privacy_text discloses vendor using whole-word specific aliases."""
    names = [str(n).strip() for n in vendor.get("names", []) if str(n).strip()]
    if not names:
        return False
    primary = names[0]
    specific_aliases = [primary] + [
        alias
        for alias in names[1:]
        if alias.lower() not in shared_aliases and len(alias) >= 2
    ]
    return _has_any_term_boundary(privacy_text, specific_aliases)


def has_negation_before(text: str, match_start: int, window_chars: int = 120) -> bool:
    """Return True when a negation cue directly governs the claim at match_start."""
    window = text[max(0, match_start - window_chars) : match_start].replace("\u2019", "'")
    for cue in NEGATION_CUE_RE.finditer(window):
        if re.search(r"\b(?:not|never)\s+$", window[: cue.start()], re.IGNORECASE):
            continue
        if NEGATED_CLAIM_PREFIX_RE.fullmatch(window, cue.end()):
            return True
        if NOUN_CLAIM_RE.match(text, match_start) and NEGATED_COORDINATION_RE.fullmatch(
            window, cue.end()
        ):
            return True
    return False


def scan_negation_aware_patterns(
    text: str,
    patterns: tuple[tuple[str, re.Pattern[str]], ...] | list[tuple[str, re.Pattern[str]]],
    *,
    excerpt_chars: int = 40,
    max_hits: int = 20,
) -> list[dict[str, str]]:
    """Scan text for regex patterns while skipping directly negated claims."""
    hits: list[dict[str, str]] = []
    for code, pattern in patterns:
        pos = 0
        while (match := pattern.search(text, pos)) is not None:
            pos = match.end()
            if has_negation_before(text, match.start()):
                boundary = CLAIM_RESTART_RE.search(text, match.start(), match.end())
                if boundary is not None:
                    pos = boundary.end()
                continue
            snippet = _normalize_space(
                text[
                    max(0, match.start() - excerpt_chars) : min(
                        len(text), match.end() + excerpt_chars
                    )
                ]
            )
            hits.append({"code": code, "excerpt": snippet})
            if len(hits) >= max_hits:
                return hits
    return hits


def _normalize_resource_url(raw_url: str) -> str:
    """Normalize a script/img/iframe src into `host/path?query` lowercase."""
    cleaned = raw_url.strip()
    if cleaned.startswith("//"):
        cleaned = "https:" + cleaned
    try:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    path = parsed.path or "/"
    out = f"{host}{path}"
    if parsed.query:
        out = f"{out}?{parsed.query}"
    return out.lower()


class _StaticDOMParser(HTMLParser):
    """Extract raw script/img/iframe URLs, inline scripts, CMP markers, links, forms."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.external_urls: list[tuple[str, str]] = []  # (tag, raw_url)
        self.inline_scripts: list[str] = []
        self.element_ids: set[str] = set()
        self.element_classes: set[str] = set()
        self.links: list[tuple[str, str]] = []  # (href, anchor_text)
        self.forms: list[dict[str, Any]] = []

        self._in_script = False
        self._script_is_json_ld = False
        self._script_buf: list[str] = []

        self._in_anchor = False
        self._anchor_href = ""
        self._anchor_buf: list[str] = []

        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        el_id = attr_map.get("id", "").strip()
        if el_id:
            self.element_ids.add(el_id)
        el_cls = attr_map.get("class", "").strip()
        if el_cls:
            for token in el_cls.split():
                self.element_classes.add(token)

        if tag == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.external_urls.append(("script", src))
            stype = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            self._in_script = True
            self._script_is_json_ld = stype == "application/ld+json"
            self._script_buf = []
        elif tag in ("img", "iframe"):
            src = attr_map.get("src", "").strip()
            if src:
                self.external_urls.append((tag, src))
        elif tag == "a":
            href = attr_map.get("href", "").strip()
            self._in_anchor = True
            self._anchor_href = href
            self._anchor_buf = []
            if self._current_form is not None and href:
                self._current_form["links"].append(href)
        elif tag == "form":
            self._current_form = {
                "action": attr_map.get("action", "").strip(),
                "contact_fields": [],
                "links": [],
                "text_chunks": [],
            }
        elif tag in ("input", "textarea") and self._current_form is not None:
            itype = attr_map.get("type", "").strip().lower()
            name = attr_map.get("name", "").strip()
            fid = attr_map.get("id", "").strip()
            placeholder = attr_map.get("placeholder", "").strip()
            aria = attr_map.get("aria-label", "").strip()
            if itype in ("email", "tel") or EMAIL_PHONE_FIELD_RE.search(
                f"{name} {fid} {placeholder} {aria}"
            ):
                self._current_form["contact_fields"].append(
                    itype or name or fid or "contact"
                )

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script" and self._in_script:
            body = "".join(self._script_buf).strip()
            if body and not self._script_is_json_ld:
                self.inline_scripts.append(body)
            self._in_script = False
            self._script_is_json_ld = False
            self._script_buf = []
        elif tag == "a" and self._in_anchor:
            text = _normalize_space("".join(self._anchor_buf))
            self.links.append((self._anchor_href, text))
            if self._current_form is not None and text:
                self._current_form["text_chunks"].append(text)
            self._in_anchor = False
            self._anchor_href = ""
            self._anchor_buf = []
        elif tag == "form" and self._current_form is not None:
            self._current_form["text"] = _normalize_space(
                " ".join(self._current_form["text_chunks"])
            )
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
            return
        if self._in_anchor:
            self._anchor_buf.append(data)
        if self._current_form is not None:
            self._current_form["text_chunks"].append(data)


def detect_static_tags_and_cmps(
    html_text: str, static_tags_pack: dict[str, Any]
) -> dict[str, Any]:
    """Run G1-static detection of tracker URLs, inline markers, and CMP markers."""
    parser = _StaticDOMParser()
    parser.feed(html_text)
    parser.close()

    vendors = static_tags_pack.get("vendors", [])
    detected_by_key: dict[str, dict[str, Any]] = {}

    for tag_name, raw_url in parser.external_urls:
        norm = _normalize_resource_url(raw_url)
        if not norm:
            continue
        for vendor in vendors:
            matched = False
            for url_pattern in vendor.get("urls", []):
                if re.search(url_pattern, norm, re.IGNORECASE):
                    matched = True
                    break
            if matched:
                key = vendor["key"]
                entry = detected_by_key.setdefault(
                    key,
                    {
                        "key": key,
                        "names": list(vendor.get("names", [key])),
                        "kind": vendor.get("kind", "analytics"),
                        "static_risk": vendor.get("static_risk", "medium"),
                        "matches": [],
                    },
                )
                entry["matches"].append(f"<{tag_name} src> {norm[:100]}")
                break

    for inline_body in parser.inline_scripts:
        for vendor in vendors:
            for marker in vendor.get("inline_markers", []):
                if re.search(marker, inline_body, re.IGNORECASE):
                    key = vendor["key"]
                    entry = detected_by_key.setdefault(
                        key,
                        {
                            "key": key,
                            "names": list(vendor.get("names", [key])),
                            "kind": vendor.get("kind", "analytics"),
                            "static_risk": vendor.get("static_risk", "medium"),
                            "matches": [],
                        },
                    )
                    entry["matches"].append(f"inline script marker ({marker})")
                    break

    detected_cmps: list[str] = []
    norm_external_hosts = {
        _normalize_resource_url(u).split("/", 1)[0] for _, u in parser.external_urls
    }
    for cmp_def in static_tags_pack.get("cmps", []):
        selector = str(cmp_def.get("selector", ""))
        host = str(cmp_def.get("host", "")).lower()
        found = False
        if selector.startswith("#") and selector[1:] in parser.element_ids:
            found = True
        elif selector.startswith(".") and selector[1:] in parser.element_classes:
            found = True
        elif host and any(h == host or h.endswith("." + host) for h in norm_external_hosts):
            found = True
        if found:
            detected_cmps.append(str(cmp_def.get("name", cmp_def.get("key", "CMP"))))

    return {
        "vendors": sorted(detected_by_key.values(), key=lambda v: v["key"]),
        "cmps": sorted(set(detected_cmps)),
        "links": parser.links,
        "forms": parser.forms,
    }


def detect_browser_copy_issues(
    html_text: str, body_text: str, general_pack: dict[str, Any]
) -> dict[str, Any]:
    """Detect em-dashes (literal + HTML entities), placeholders, and placement guarantees."""
    stripped_markup = SCRIPT_STYLE_BLOCK_RE.sub(" ", html_text)
    entity_matches = EM_DASH_ENTITY_RE.findall(stripped_markup)
    literal_count = body_text.count(EM_DASH_CHAR)
    # Entities decoded by HTMLParser appear in body_text too; count max/distinct cleanly.
    total_em_dash_occurrences = max(literal_count, len(entity_matches))

    placeholder_hits: list[str] = []
    for raw_pattern in general_pack.get("placeholder_patterns", []):
        for match in re.finditer(raw_pattern, body_text, re.IGNORECASE):
            placeholder_hits.append(match.group(0))

    placement_hits = scan_negation_aware_patterns(
        body_text,
        PROHIBITED_PLACEMENT_PATTERNS,
        excerpt_chars=int(general_pack.get("excerpt_chars", 40)),
        max_hits=int(general_pack.get("max_findings", 20)),
    )

    return {
        "em_dash_literal_count": literal_count,
        "em_dash_entity_count": len(entity_matches),
        "em_dash_total_count": total_em_dash_occurrences,
        "placeholder_hits": placeholder_hits[:10],
        "prohibited_placement_hits": placement_hits,
    }


def check_offer_price_visibility(
    page_label: str,
    title: str,
    headings: list[str],
    schema_types: list[str],
    body_text: str,
) -> dict[str, Any]:
    """Check whether pricing/service/Offer pages expose a visible price in raw HTML."""
    is_offer_schema = bool(set(schema_types) & OFFER_SCHEMA_TYPES)
    heading_haystack = " ".join([page_label, title, *headings])
    is_pricing_hint = bool(PRICING_PAGE_HINT_RE.search(heading_haystack))
    applies = is_offer_schema or is_pricing_hint
    if not applies:
        return {"applicable": False, "has_visible_price": None}
    has_price = bool(VISIBLE_PRICE_RE.search(body_text))
    return {"applicable": True, "has_visible_price": has_price}


def _scan_general_marketing_claims(
    body_text: str, general_pack: dict[str, Any]
) -> dict[str, Any]:
    """Run G6-preview: unnegated guarantees, unsourced superlatives, undisclosed testimonials."""
    excerpt_chars = int(general_pack.get("excerpt_chars", 40))
    max_findings = int(general_pack.get("max_findings", 20))

    # 1. Unnegated guarantees (hyphen-aware boundaries so "no risk" does not match inside "no risk-free")
    guarantee_terms = general_pack.get("guarantee", {}).get("terms", [])
    guarantee_patterns = [
        (
            "unnegated_guarantee",
            re.compile(
                rf"(?<![A-Za-z0-9-]){re.escape(term)}(?![A-Za-z0-9-])",
                re.IGNORECASE,
            ),
        )
        for term in guarantee_terms
    ]
    guarantee_hits = scan_negation_aware_patterns(
        body_text, guarantee_patterns, excerpt_chars=excerpt_chars, max_hits=max_findings
    )

    # 2. Unsourced superlatives
    sup_cfg = general_pack.get("superlative", {})
    src_cfg = general_pack.get("source", {})
    src_window = int(src_cfg.get("window", 160))
    src_terms = [t.lower() for t in src_cfg.get("terms", [])]
    src_marker_re = re.compile(src_cfg.get("marker", r"^\s?(?:\*|\[\d{1,2}\])"))

    superlative_hits: list[dict[str, str]] = []
    for raw_pat in sup_cfg.get("patterns", []):
        pat = re.compile(raw_pat, re.IGNORECASE)
        for match in pat.finditer(body_text):
            if has_negation_before(body_text, match.start()):
                continue
            after = body_text[match.end() : min(len(body_text), match.end() + src_window)]
            around = body_text[
                max(0, match.start() - src_window) : min(
                    len(body_text), match.end() + src_window
                )
            ].lower()
            has_source = bool(src_marker_re.search(after)) or _has_any_term_boundary(
                around, src_terms
            )
            if has_source:
                continue
            snippet = _normalize_space(
                body_text[
                    max(0, match.start() - excerpt_chars) : min(
                        len(body_text), match.end() + excerpt_chars
                    )
                ]
            )
            superlative_hits.append({"code": "unsourced_superlative", "excerpt": snippet})
            if len(superlative_hits) >= max_findings:
                break
        if len(superlative_hits) >= max_findings:
            break

    # 3. Undisclosed testimonials
    ts_cfg = general_pack.get("testimonial_signal", {})
    td_terms = general_pack.get("testimonial_disclosure", {}).get("terms", [])
    has_testimonial = _has_any_term_boundary(
        body_text, list(ts_cfg.get("terms", []))
    ) or any(re.search(p, body_text) for p in ts_cfg.get("patterns", []))
    has_testimonial_disclosure = _has_any_term_boundary(body_text, list(td_terms))
    undisclosed_testimonial = has_testimonial and not has_testimonial_disclosure

    return {
        "guarantee_hits": guarantee_hits,
        "superlative_hits": superlative_hits,
        "has_testimonial": has_testimonial,
        "has_testimonial_disclosure": has_testimonial_disclosure,
        "undisclosed_testimonial": undisclosed_testimonial,
    }


def _scan_adviser_preview(
    page_label: str,
    body_text: str,
    links: list[tuple[str, str]],
    adviser_pack: dict[str, Any],
) -> dict[str, Any]:
    """Run I1-preview static adviser heuristics using public ecfr.gov references."""
    return_patterns = [
        ("adviser_prohibited_return", re.compile(pat, re.IGNORECASE))
        for pat in adviser_pack.get("prohibited_return_patterns", [])
    ]
    return_hits = scan_negation_aware_patterns(body_text, return_patterns)

    link_haystack = " ".join(f"{href} {text}" for href, text in links)
    combined_text = f"{body_text} {link_haystack}"

    has_disclosure = _has_any_term_boundary(
        combined_text, list(adviser_pack.get("disclosure_terms", []))
    )
    has_form_crs = _has_any_term_boundary(
        combined_text, list(adviser_pack.get("form_crs_terms", []))
    )

    perf_patterns = [
        ("adviser_performance_claim", re.compile(pat, re.IGNORECASE))
        for pat in adviser_pack.get("performance_claim_patterns", [])
    ]
    perf_hits = scan_negation_aware_patterns(body_text, perf_patterns)
    has_perf_disclosure = _has_any_term_boundary(
        body_text, list(adviser_pack.get("performance_disclosure_terms", []))
    )
    perf_gap = bool(perf_hits) and not has_perf_disclosure

    rating_patterns = [
        ("adviser_rating_claim", re.compile(pat, re.IGNORECASE))
        for pat in adviser_pack.get("rating_patterns", [])
    ]
    rating_hits = scan_negation_aware_patterns(body_text, rating_patterns)
    has_rating_disclosure = _has_any_term_boundary(
        body_text, list(adviser_pack.get("rating_disclosure_terms", []))
    )
    rating_gap = bool(rating_hits) and not has_rating_disclosure

    return {
        "page": page_label,
        "prohibited_return_hits": return_hits,
        "has_disclosure_cue": has_disclosure,
        "has_form_crs_cue": has_form_crs,
        "performance_hits": perf_hits,
        "performance_disclosure_gap": perf_gap,
        "rating_hits": rating_hits,
        "rating_disclosure_gap": rating_gap,
        "references": adviser_pack.get("references", []),
    }


def _scan_healthcare_preview(
    page_label: str,
    body_text: str,
    static_vendors: list[dict[str, Any]],
    healthcare_pack: dict[str, Any],
) -> dict[str, Any]:
    """Run I2-preview static healthcare heuristics using public HHS/FTC references."""
    combined_lower = f"{page_label} {body_text}".lower()
    matched_keywords = [
        kw
        for kw in healthcare_pack.get("health_page_keywords", [])
        if re.search(rf"\b{re.escape(kw.lower())}\b", combined_lower)
    ]
    is_health_page = len(matched_keywords) >= 2

    risky_vendors = [
        v["key"]
        for v in static_vendors
        if v.get("kind") in ("advertising", "marketing")
        or v.get("static_risk") == "high"
    ]
    tracker_on_health_page = is_health_page and bool(risky_vendors)

    cure_patterns = [
        ("healthcare_unsubstantiated_claim", re.compile(pat, re.IGNORECASE))
        for pat in healthcare_pack.get("unsubstantiated_health_claims", [])
    ]
    cure_hits = scan_negation_aware_patterns(body_text, cure_patterns)

    has_privacy_notice = _has_any_term_boundary(
        combined_lower, list(healthcare_pack.get("privacy_notice_terms", []))
    )

    return {
        "page": page_label,
        "is_health_page": is_health_page,
        "matched_keywords": matched_keywords[:8],
        "tracker_vendors_on_health_page": risky_vendors if is_health_page else [],
        "tracker_on_health_page": tracker_on_health_page,
        "unsubstantiated_claim_hits": cure_hits,
        "has_privacy_notice": has_privacy_notice,
        "references": healthcare_pack.get("references", []),
    }


def build_not_observed_dynamic_checks(
    profile: str, *, citations_verified: bool
) -> list[dict[str, Any]]:
    """Return dynamic checks that static stdlib execution cannot observe."""
    items: list[dict[str, Any]] = [
        {
            "id": "runtime_g1_pre_consent_tags",
            "lens": "compliance",
            "status": "not_observed",
            "scored": False,
            "weight": 0,
            "reason": "Live pre-consent network tag firing requires headless browser execution.",
        },
        {
            "id": "runtime_g2_gpc_signal",
            "lens": "compliance",
            "status": "not_observed",
            "scored": False,
            "weight": 0,
            "reason": "Global Privacy Control (Sec-GPC: 1 / navigator.globalPrivacyControl) response requires a live browser.",
        },
        {
            "id": "runtime_g3_consent_banner",
            "lens": "compliance",
            "status": "not_observed",
            "scored": False,
            "weight": 0,
            "reason": "Consent banner first-screen visibility and reject-button symmetry require a rendered DOM.",
        },
        {
            "id": "runtime_g7_lighthouse_a11y",
            "lens": "seo_compliance",
            "status": "not_observed",
            "scored": False,
            "weight": 0,
            "reason": "Mobile Lighthouse accessibility scoring requires Chromium and Lighthouse.",
        },
    ]
    if not citations_verified:
        items.append(
            {
                "id": "live_ai_citations",
                "lens": "geo",
                "status": "not_observed",
                "scored": False,
                "weight": 0,
                "reason": "Live AI-engine citation tracking requires logged-out prompt observations (--citations).",
            }
        )
    if profile == "healthcare":
        items.append(
            {
                "id": "runtime_i2_health_trackers",
                "lens": "compliance",
                "status": "not_observed",
                "scored": False,
                "weight": 0,
                "reason": "Runtime pixel firing on authenticated or dynamic patient journeys requires a live browser.",
            }
        )
    return items


def run_static_compliance_suite(
    page_inputs: list[dict[str, Any]],
    *,
    profile: str = "general",
    packs_dir: Path | None = None,
) -> dict[str, Any]:
    """Run G1-static, G4-static, G5-static, G6-preview, copy hygiene, Offer/price, and profile previews.

    Each item in `page_inputs` must contain:
      - `page`: str label
      - `html`: str raw HTML
      - `body_text`: str decoded visible body text
      - `title`: str page title
      - `headings`: list[str] H1+H2+H3 headings
      - `schema_types`: list[str] JSON-LD @type values
    """
    if profile not in VALID_PROFILES:
        raise ValueError(
            f"Unsupported profile {profile!r}; expected one of {VALID_PROFILES}."
        )

    general_pack = load_pack("general", packs_dir=packs_dir)
    static_tags_pack = load_pack("static_tags", packs_dir=packs_dir)
    adviser_pack = (
        load_pack("adviser_preview", packs_dir=packs_dir) if profile == "adviser" else None
    )
    healthcare_pack = (
        load_pack("healthcare_preview", packs_dir=packs_dir)
        if profile == "healthcare"
        else None
    )

    findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    per_page: list[dict[str, Any]] = []

    all_detected_vendors: dict[str, dict[str, Any]] = {}
    all_detected_cmps: set[str] = set()
    any_privacy_link = False
    privacy_page_texts: list[str] = []
    total_contact_forms = 0
    forms_missing_consent = 0
    any_adviser_disclosure = False
    any_adviser_crs = False
    any_health_page = False
    any_health_tracker_page = False
    any_health_privacy_notice = False
    any_offer_page = False
    any_offer_missing_price = False

    form_consent_terms = [
        t.lower() for t in general_pack.get("form_consent", {}).get("terms", [])
    ]

    for item in page_inputs:
        page_label = item["page"]
        html_text = item["html"]
        body_text = item["body_text"]
        title = item.get("title", "")
        headings = item.get("headings", [])
        schema_types = item.get("schema_types", [])

        # G1-static: tags & CMPs
        tag_info = detect_static_tags_and_cmps(html_text, static_tags_pack)
        for v in tag_info["vendors"]:
            existing = all_detected_vendors.setdefault(
                v["key"],
                {
                    "key": v["key"],
                    "names": v["names"],
                    "kind": v["kind"],
                    "static_risk": v["static_risk"],
                    "pages": [],
                },
            )
            if page_label not in existing["pages"]:
                existing["pages"].append(page_label)
        all_detected_cmps.update(tag_info["cmps"])

        # Privacy link / privacy page detection for G4-static
        for href, anchor_text in tag_info["links"]:
            if PRIVACY_LINK_RE.search(f"{href} {anchor_text}"):
                any_privacy_link = True
                break
        if PRIVACY_LINK_RE.search(f"{page_label} {title}"):
            privacy_page_texts.append(body_text.lower())

        # G5-static: lead forms with email/phone
        page_forms_missing = 0
        for form in tag_info["forms"]:
            if not form["contact_fields"]:
                continue
            total_contact_forms += 1
            form_haystack = (
                form["text"] + " " + " ".join(form["links"])
            ).lower()
            has_privacy_in_form = bool(PRIVACY_LINK_RE.search(form_haystack))
            has_consent_term = _has_any_term_boundary(form_haystack, form_consent_terms)
            if not (has_privacy_in_form or has_consent_term):
                forms_missing_consent += 1
                page_forms_missing += 1
        if page_forms_missing > 0:
            findings.append(
                {
                    "id": "form_missing_consent_or_privacy_link",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "high",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` has {page_forms_missing} contact/lead `<form>` asking for "
                        "email or phone without a nearby privacy link or consent notice (G5-static)."
                    ),
                    "commercial_impact": "Lead forms lacking clear privacy and consent wording create trust and privacy compliance risk.",
                    "scope_trade": "Do Now: add a clear privacy policy link and plain-language consent line directly inside the form.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )

        # G6-preview: general marketing claims
        g6 = _scan_general_marketing_claims(body_text, general_pack)
        if g6["guarantee_hits"]:
            excerpts = "; ".join(h["excerpt"] for h in g6["guarantee_hits"][:3])
            findings.append(
                {
                    "id": "unnegated_guarantee_claim",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "high",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` contains {len(g6['guarantee_hits'])} unnegated guarantee/risk-free "
                        f"claim(s) (G6-preview): {excerpts}"
                    ),
                    "commercial_impact": "Unqualified guarantee language creates deceptive-marketing and regulatory exposure.",
                    "scope_trade": "Do Now: qualify or substantiate claims with clear terms, or remove unqualified guarantees.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        if g6["superlative_hits"]:
            excerpts = "; ".join(h["excerpt"] for h in g6["superlative_hits"][:3])
            findings.append(
                {
                    "id": "unsourced_superlative_claim",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` contains {len(g6['superlative_hits'])} unsourced superlative "
                        f"claim(s) (G6-preview): {excerpts}"
                    ),
                    "commercial_impact": "Unsourced #1 or 'best' claims weaken editorial credibility and invite substantiation challenges.",
                    "scope_trade": "Do Now: attach a dated third-party source or replace with verifiable factual copy.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        if g6["undisclosed_testimonial"]:
            findings.append(
                {
                    "id": "undisclosed_testimonial_preview",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` displays testimonial or review cues without nearby "
                        "compensation, client-status, or typicality disclosure wording (G6-preview)."
                    ),
                    "commercial_impact": "Undisclosed testimonials risk FTC endorsement guideline issues and regulated-marketing gaps.",
                    "scope_trade": "Do Now: add plain-language client status, compensation, and conflict disclosures near reviews.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )

        # Browser copy hygiene
        copy_info = detect_browser_copy_issues(html_text, body_text, general_pack)
        if copy_info["em_dash_total_count"] > 0:
            findings.append(
                {
                    "id": "browser_copy_em_dash",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance_copy",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` contains {copy_info['em_dash_total_count']} em-dash "
                        f"occurrence(s) in browser-rendered copy (literal: {copy_info['em_dash_literal_count']}, "
                        f"HTML entities: {copy_info['em_dash_entity_count']})."
                    ),
                    "commercial_impact": "Violates browser-rendered copy hygiene standards; replace with colon, period, comma, or parentheses.",
                    "scope_trade": "Do Now: clean em-dashes and em-dash HTML entities in user-facing copy.",
                    "action_priority": "do_now",
                    "requires_human_verification": False,
                }
            )
        if copy_info["placeholder_hits"]:
            sample = ", ".join(copy_info["placeholder_hits"][:4])
            findings.append(
                {
                    "id": "browser_copy_placeholder_leak",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance_copy",
                    "severity": "high",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` exposes template placeholder text in visible HTML: {sample}"
                    ),
                    "commercial_impact": "Unreplaced template placeholders damage buyer trust and search quality.",
                    "scope_trade": "Do Now: replace all placeholder tokens with verified copy before publishing.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        if copy_info["prohibited_placement_hits"]:
            excerpts = "; ".join(
                h["excerpt"] for h in copy_info["prohibited_placement_hits"][:3]
            )
            findings.append(
                {
                    "id": "prohibited_placement_guarantee",
                    "page": page_label,
                    "category": "compliance_and_claims",
                    "lens": "compliance_copy",
                    "severity": "critical",
                    "evidence_layer": "observed_html",
                    "summary": (
                        f"Page `{page_label}` contains {len(copy_info['prohibited_placement_hits'])} "
                        f"prohibited guaranteed AI/search placement claim(s): {excerpts}"
                    ),
                    "commercial_impact": "Guaranteed AI or search placement promises create reputational and contractual risk.",
                    "scope_trade": "Do Now (Mandatory Gate): remove all guaranteed placement claims before publishing.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )

        # Visible Offer/price raw-HTML check
        offer_info = check_offer_price_visibility(
            page_label, title, headings, schema_types, body_text
        )
        if offer_info["applicable"]:
            any_offer_page = True
            if not offer_info["has_visible_price"]:
                any_offer_missing_price = True
                findings.append(
                    {
                        "id": "missing_offer_price_html",
                        "page": page_label,
                        "category": "citation_shape",
                        "lens": "seo_geo",
                        "severity": "medium",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` appears to be a pricing, fee, or Offer page but exposes "
                            "no visible currency or fee figure in raw HTML."
                        ),
                        "commercial_impact": "Buyers and AI answer engines skip pricing pages that hide fees behind JavaScript or vague phrasing.",
                        "scope_trade": "Do Now: render transparent starting prices, fee ranges, or pricing tiers in plain HTML.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )

        # I1-preview (opt-in --profile adviser)
        adviser_info = None
        if adviser_pack is not None:
            adviser_info = _scan_adviser_preview(
                page_label, body_text, tag_info["links"], adviser_pack
            )
            if adviser_info["has_disclosure_cue"]:
                any_adviser_disclosure = True
            if adviser_info["has_form_crs_cue"]:
                any_adviser_crs = True
            if adviser_info["prohibited_return_hits"]:
                excerpts = "; ".join(
                    h["excerpt"] for h in adviser_info["prohibited_return_hits"][:3]
                )
                findings.append(
                    {
                        "id": "adviser_prohibited_return_claim",
                        "page": page_label,
                        "category": "compliance_and_claims",
                        "lens": "compliance",
                        "severity": "critical",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` contains {len(adviser_info['prohibited_return_hits'])} "
                            f"guaranteed or risk-free return claim(s) under adviser preview (I1-preview; "
                            f"see 17 CFR 275.206(4)-1): {excerpts}"
                        ),
                        "commercial_impact": "Guaranteed or risk-free return claims pose severe adviser marketing compliance risk.",
                        "scope_trade": "Do Now (Mandatory Compliance Gate): escalate to compliance reviewer and remove unqualified return guarantees.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )
            if adviser_info["performance_disclosure_gap"]:
                findings.append(
                    {
                        "id": "adviser_performance_disclosure_gap",
                        "page": page_label,
                        "category": "compliance_and_claims",
                        "lens": "compliance",
                        "severity": "high",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` references investment performance figures without nearby "
                            "net-of-fees or past-performance disclosure cues (I1-preview; 17 CFR 275.206(4)-1)."
                        ),
                        "commercial_impact": "Performance statements without required fee and past-performance context cannot ship safely.",
                        "scope_trade": "Do Now: verify net-of-fees presentation and required disclosures with compliance counsel.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )
            if adviser_info["rating_disclosure_gap"]:
                findings.append(
                    {
                        "id": "adviser_rating_disclosure_gap",
                        "page": page_label,
                        "category": "compliance_and_claims",
                        "lens": "compliance",
                        "severity": "medium",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` references third-party ratings or rankings without nearby "
                            "criteria, time-period, or compensation disclosure cues (I1-preview; 17 CFR 275.206(4)-1)."
                        ),
                        "commercial_impact": "Third-party ratings require clear criteria, date, and compensation disclosures.",
                        "scope_trade": "Do Now: add rating date, award provider, and compensation disclosures beside the badge.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )

        # I2-preview (opt-in --profile healthcare)
        healthcare_info = None
        if healthcare_pack is not None:
            healthcare_info = _scan_healthcare_preview(
                page_label, body_text, tag_info["vendors"], healthcare_pack
            )
            if healthcare_info["is_health_page"]:
                any_health_page = True
            if healthcare_info["has_privacy_notice"]:
                any_health_privacy_notice = True
            if healthcare_info["tracker_on_health_page"]:
                any_health_tracker_page = True
                vendor_list = ", ".join(healthcare_info["tracker_vendors_on_health_page"])
                findings.append(
                    {
                        "id": "healthcare_tracker_on_health_page",
                        "page": page_label,
                        "category": "compliance_and_claims",
                        "lens": "compliance",
                        "severity": "critical",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` contains healthcare/patient keywords alongside embedded "
                            f"tracking script(s) ({vendor_list}) in raw HTML (I2-preview; HHS OCR guidance)."
                        ),
                        "commercial_impact": "Third-party ad or analytics trackers on patient-facing health pages create acute HIPAA/FTC privacy exposure.",
                        "scope_trade": "Do Now: remove third-party ad/behavioral trackers from health pages or gate behind compliant server-side architecture with counsel review.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )
            if healthcare_info["unsubstantiated_claim_hits"]:
                excerpts = "; ".join(
                    h["excerpt"] for h in healthcare_info["unsubstantiated_claim_hits"][:3]
                )
                findings.append(
                    {
                        "id": "healthcare_unsubstantiated_claim",
                        "page": page_label,
                        "category": "compliance_and_claims",
                        "lens": "compliance",
                        "severity": "critical",
                        "evidence_layer": "observed_html",
                        "summary": (
                            f"Page `{page_label}` contains {len(healthcare_info['unsubstantiated_claim_hits'])} "
                            f"unsubstantiated cure or miracle health claim(s) (I2-preview; FTC guidance): {excerpts}"
                        ),
                        "commercial_impact": "Unsubstantiated cure or guaranteed outcome claims create serious FTC enforcement risk.",
                        "scope_trade": "Do Now (Mandatory Review): remove unqualified cure/outcome promises and cite clinical evidence where appropriate.",
                        "action_priority": "do_now",
                        "requires_human_verification": True,
                    }
                )

        per_page.append(
            {
                "page": page_label,
                "static_vendors": tag_info["vendors"],
                "cmps": tag_info["cmps"],
                "forms_missing_consent": page_forms_missing,
                "g6_preview": g6,
                "copy_hygiene": copy_info,
                "offer_price": offer_info,
                "adviser_preview": adviser_info,
                "healthcare_preview": healthcare_info,
            }
        )

    # Site-wide G1-static summary check
    high_risk_vendors = [
        v
        for v in all_detected_vendors.values()
        if v["kind"] in ("advertising", "marketing") or v["static_risk"] == "high"
    ]
    if high_risk_vendors:
        vendor_names = ", ".join(sorted(v["names"][0] for v in high_risk_vendors))
        cmp_note = (
            f" CMP marker(s) detected ({', '.join(sorted(all_detected_cmps))}), "
            "but static HTML inspection cannot prove whether tags are blocked before consent."
            if all_detected_cmps
            else " No static consent-management platform (CMP) marker was detected in raw HTML."
        )
        findings.append(
            {
                "id": "static_tracker_pre_consent",
                "page": "site",
                "category": "compliance_and_claims",
                "lens": "compliance",
                "severity": "medium" if all_detected_cmps else "high",
                "evidence_layer": "observed_html",
                "summary": (
                    f"Raw HTML embeds {len(high_risk_vendors)} advertising/marketing/identifier tracker(s) "
                    f"({vendor_names}) (G1-static).{cmp_note}"
                ),
                "commercial_impact": "Trackers embedded directly in initial HTML often fire before user consent, creating state privacy and ad-platform risk.",
                "scope_trade": "Do Now: gate marketing and analytics tags behind explicit consent and verify pre-click network requests in a real browser.",
                "action_priority": "do_now",
                "requires_human_verification": True,
            }
        )
    checks.append(
        {
            "id": "g1_static_no_ungated_trackers",
            "lens": "compliance",
            "status": "failed" if high_risk_vendors else "passed",
            "scored": True,
            "weight": 15,
        }
    )

    # Site-wide G4-static checks
    if not any_privacy_link and not privacy_page_texts:
        findings.append(
            {
                "id": "missing_privacy_policy_link",
                "page": "site",
                "category": "compliance_and_claims",
                "lens": "compliance",
                "severity": "high",
                "evidence_layer": "observed_html",
                "summary": "No link to a privacy policy page was detected across audited HTML pages (G4-static).",
                "commercial_impact": "Commercial sites collecting inquiries or loading scripts need an accessible, accurate privacy notice.",
                "scope_trade": "Do Now: link an accurate privacy policy from the global footer and all lead forms.",
                "action_priority": "do_now",
                "requires_human_verification": True,
            }
        )
    checks.append(
        {
            "id": "g4_static_privacy_link",
            "lens": "compliance",
            "status": "passed" if (any_privacy_link or privacy_page_texts) else "failed",
            "scored": True,
            "weight": 10,
        }
    )

    unmentioned_vendors: list[str] = []
    if high_risk_vendors and privacy_page_texts:
        combined_privacy = "\n".join(privacy_page_texts)
        shared_aliases = _shared_vendor_aliases(static_tags_pack)
        for v in high_risk_vendors:
            if not _vendor_disclosed_in_privacy(v, combined_privacy, shared_aliases):
                unmentioned_vendors.append(v["names"][0])
        if unmentioned_vendors:
            findings.append(
                {
                    "id": "privacy_policy_missing_static_vendor",
                    "page": "privacy",
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        "Audited privacy page does not mention detected static tracker vendor(s): "
                        + ", ".join(sorted(unmentioned_vendors))
                        + " (G4-static)."
                    ),
                    "commercial_impact": "Mismatch between embedded trackers and privacy disclosures creates transparency and regulatory risk.",
                    "scope_trade": "Do Now: update privacy disclosures or remove unused tracking scripts.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        checks.append(
            {
                "id": "g4_static_privacy_vendor_coverage",
                "lens": "compliance",
                "status": "failed" if unmentioned_vendors else "passed",
                "scored": True,
                "weight": 10,
            }
        )
    elif high_risk_vendors and not privacy_page_texts:
        checks.append(
            {
                "id": "g4_static_privacy_vendor_coverage",
                "lens": "compliance",
                "status": "not_observed",
                "scored": False,
                "weight": 0,
                "reason": "Privacy policy HTML was not included in the audited pages.",
            }
        )
    else:
        checks.append(
            {
                "id": "g4_static_privacy_vendor_coverage",
                "lens": "compliance",
                "status": "not_applicable",
                "scored": False,
                "weight": 0,
            }
        )

    # G5-static scored check
    if total_contact_forms == 0:
        checks.append(
            {
                "id": "g5_static_form_consent",
                "lens": "compliance",
                "status": "not_applicable",
                "scored": False,
                "weight": 0,
            }
        )
    else:
        checks.append(
            {
                "id": "g5_static_form_consent",
                "lens": "compliance",
                "status": "failed" if forms_missing_consent > 0 else "passed",
                "scored": True,
                "weight": 10,
            }
        )

    # G6-preview scored check
    any_g6_issue = any(
        p["g6_preview"]["guarantee_hits"]
        or p["g6_preview"]["superlative_hits"]
        or p["g6_preview"]["undisclosed_testimonial"]
        for p in per_page
    )
    checks.append(
        {
            "id": "g6_preview_marketing_claims",
            "lens": "compliance",
            "status": "failed" if any_g6_issue else "passed",
            "scored": True,
            "weight": 10,
        }
    )

    # Browser copy hygiene scored checks
    any_em_dash = any(p["copy_hygiene"]["em_dash_total_count"] > 0 for p in per_page)
    any_placeholder = any(bool(p["copy_hygiene"]["placeholder_hits"]) for p in per_page)
    any_placement_guarantee = any(
        bool(p["copy_hygiene"]["prohibited_placement_hits"]) for p in per_page
    )
    checks.extend(
        [
            {
                "id": "copy_no_browser_em_dashes",
                "lens": "compliance_copy",
                "status": "failed" if any_em_dash else "passed",
                "scored": True,
                "weight": 5,
            },
            {
                "id": "copy_no_placeholder_leaks",
                "lens": "compliance_copy",
                "status": "failed" if any_placeholder else "passed",
                "scored": True,
                "weight": 5,
            },
            {
                "id": "copy_no_placement_guarantees",
                "lens": "compliance_copy",
                "status": "failed" if any_placement_guarantee else "passed",
                "scored": True,
                "weight": 10,
            },
        ]
    )

    # Offer/price raw-HTML visibility check
    if any_offer_page:
        checks.append(
            {
                "id": "offer_visible_price_html",
                "lens": "seo_geo",
                "status": "failed" if any_offer_missing_price else "passed",
                "scored": True,
                "weight": 5,
            }
        )
    else:
        checks.append(
            {
                "id": "offer_visible_price_html",
                "lens": "seo_geo",
                "status": "not_applicable",
                "scored": False,
                "weight": 0,
            }
        )

    # Profile-specific site-wide checks
    if profile == "adviser":
        if not any_adviser_disclosure:
            findings.append(
                {
                    "id": "adviser_missing_disclosure_cue",
                    "page": "site",
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "high",
                    "evidence_layer": "observed_html",
                    "summary": (
                        "No regulatory, Form ADV, fiduciary, or past-performance disclosure cue was "
                        "detected across audited pages under `--profile adviser` (I1-preview)."
                    ),
                    "commercial_impact": "Adviser marketing pages lacking required disclosure cues cannot publish without compliance sign-off.",
                    "scope_trade": "Do Now (Mandatory Compliance Gate): verify approved Form ADV and fiduciary disclosures with compliance counsel.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        if not any_adviser_crs:
            findings.append(
                {
                    "id": "adviser_missing_form_crs_link",
                    "page": "site",
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        "No Form CRS / Relationship Summary link or cue was detected across audited "
                        "pages under `--profile adviser` (I1-preview; 17 CFR 275.204-5)."
                    ),
                    "commercial_impact": "Retail investment advisers must display Form CRS prominently on their public website.",
                    "scope_trade": "Do Now: verify whether Form CRS applies to your firm and link it prominently if required.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        any_adviser_claim_issue = any(
            (p["adviser_preview"] or {}).get("prohibited_return_hits")
            or (p["adviser_preview"] or {}).get("performance_disclosure_gap")
            or (p["adviser_preview"] or {}).get("rating_disclosure_gap")
            for p in per_page
        )
        checks.append(
            {
                "id": "i1_adviser_static_preview",
                "lens": "compliance",
                "status": (
                    "failed"
                    if (not any_adviser_disclosure or any_adviser_claim_issue)
                    else "passed"
                ),
                "scored": True,
                "weight": 15,
            }
        )

    if profile == "healthcare":
        if not any_health_privacy_notice:
            findings.append(
                {
                    "id": "healthcare_missing_privacy_notice",
                    "page": "site",
                    "category": "compliance_and_claims",
                    "lens": "compliance",
                    "severity": "medium",
                    "evidence_layer": "observed_html",
                    "summary": (
                        "No HIPAA or Notice of Privacy Practices mention was detected across audited "
                        "pages under `--profile healthcare` (I2-preview)."
                    ),
                    "commercial_impact": "Covered healthcare organizations need an accessible Notice of Privacy Practices online.",
                    "scope_trade": "Do Now: verify whether HIPAA applies and link the Notice of Privacy Practices from the global footer.",
                    "action_priority": "do_now",
                    "requires_human_verification": True,
                }
            )
        any_health_claim_issue = any(
            bool((p["healthcare_preview"] or {}).get("unsubstantiated_claim_hits"))
            for p in per_page
        )
        checks.append(
            {
                "id": "i2_healthcare_static_preview",
                "lens": "compliance",
                "status": (
                    "failed"
                    if (any_health_tracker_page or any_health_claim_issue)
                    else "passed"
                ),
                "scored": True,
                "weight": 15,
            }
        )

    return {
        "profile": profile,
        "detected_vendors": sorted(
            all_detected_vendors.values(), key=lambda item: item["key"]
        ),
        "detected_cmps": sorted(all_detected_cmps),
        "privacy_link_detected": any_privacy_link or bool(privacy_page_texts),
        "unmentioned_static_vendors": sorted(unmentioned_vendors),
        "contact_forms_audited": total_contact_forms,
        "contact_forms_missing_consent": forms_missing_consent,
        "health_pages_detected": any_health_page,
        "pages": per_page,
        "checks": checks,
        "findings": findings,
    }
