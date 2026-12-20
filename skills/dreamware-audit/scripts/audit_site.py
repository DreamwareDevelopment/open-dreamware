#!/usr/bin/env python3
"""Standalone pure-stdlib SEO + GEO + Regulated Compliance site audit CLI.

Audits local HTML snapshots offline by default (--path) or performs an explicit
opt-in SSRF-guarded shallow live fetch (--url, <= 6 pages, raw HTML only) using
only Python 3.10+ standard library modules and zero API keys.

Enforces strict separation between observed evidence and unverified claims,
computes integer half-round-up risk-tier scores exclusively over checks that
ran and apply, surfaces NOT_OBSERVED dynamic checks transparently, and ends
with mandatory unchecked human verification gates. Not legal advice.
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import score as score_mod
import site_fetch
import static_checks


MAX_HTML_BYTES = 2 * 1024 * 1024
MAX_AUX_BYTES = 1 * 1024 * 1024
MAX_PAGES = 200

AI_CRAWLERS = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "Claude-SearchBot",
    "PerplexityBot",
    "Google-Extended",
    "Bingbot",
)

ALLOWED_CITATION_STATUSES = frozenset({"CITED", "MENTIONED", "ABSENT", "NOT_OBSERVED"})

QUESTION_STARTERS = frozenset(
    {
        "what",
        "how",
        "why",
        "when",
        "who",
        "which",
        "where",
        "can",
        "does",
        "do",
        "is",
        "are",
        "should",
        "will",
        "compare",
        "best",
        "vs",
    }
)

BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "details",
        "div",
        "dl",
        "dt",
        "figcaption",
        "figure",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "ul",
    }
)

IGNORED_TEXT_TAGS = frozenset({"script", "style", "noscript", "template"})
JS_SHELL_IDS = frozenset({"root", "app", "__next", "__nuxt", "svelte"})

WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'/-]*")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
NUMBER_TOKEN_RE = re.compile(
    r"(?:\$\s?\d[\d,]{0,18}(?:\.\d{1,12})?|\b\d[\d,]{0,18}(?:\.\d{1,12})?\s*(?:%|(?:percent|x|bps|basis points|million|billion|clients|years|days|hours)\b))",
    re.IGNORECASE,
)
XML_UNSAFE_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
DATE_TOKEN_RE = re.compile(
    r"\b(?:20[1-3]\d|19\d\d|Q[1-4]\s*20[1-3]\d|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+20[1-3]\d|20[1-3]\d-\d{2}-\d{2})\b",
    re.IGNORECASE,
)
FRESHNESS_TEXT_RE = re.compile(
    r"\b(?:last\s+updated|updated|last\s+reviewed|reviewed|published)\b[^.\n]{0,40}\b(?:20[1-3]\d(?:-\d{2}-\d{2})?|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+20[1-3]\d)",
    re.IGNORECASE,
)

PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
VENDOR_NOTE_SECTION_RE = re.compile(
    r"\n---\n+## From the makers of this skill\b.*\Z", re.DOTALL
)

PROFILE_LABELS = {
    "general": "General (Universal Marketing & Privacy Static Preview)",
    "adviser": "Adviser (Investment Adviser Static Preview, Public Sources)",
    "healthcare": "Healthcare (Patient Privacy & Health Claims Static Preview, Public Sources)",
}


class Refusal(ValueError):
    """Fail-closed error raised when required inputs or contracts are invalid."""


def default_template_path() -> Path:
    return Path(__file__).resolve().parent.parent / "templates" / "audit_report.md"


def _normalize_space(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _words(text: str) -> list[str]:
    return WORD_RE.findall(text)


def _is_within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _read_bounded_text(path: Path, max_bytes: int) -> str:
    limit_error = f"Audit input exceeds the {max_bytes}-byte size limit."
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, open_flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refusal("Audit input must be a regular file.")
        if info.st_size > max_bytes:
            raise Refusal(limit_error)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise Refusal(limit_error)
    return data.decode("utf-8", errors="replace")


def _normalize_iso_8601(value: str) -> str:
    if value.endswith(("Z", "z")):
        return value[:-1] + "+00:00"
    return value


def _is_iso_8601(value: str) -> bool:
    normalized = _normalize_iso_8601(value)
    for parse in (date.fromisoformat, datetime.fromisoformat):
        try:
            parse(normalized)
        except ValueError:
            continue
        return True
    return False


def _validate_audit_date(value: str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise Refusal("audit_date must be an ISO-8601 date string (YYYY-MM-DD).")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise Refusal("audit_date must be an ISO-8601 date string (YYYY-MM-DD).") from exc
    return value


def _http_hostname(url: str) -> str | None:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if (
            parsed.scheme in ("http", "https")
            and hostname
            and not any(character.isspace() for character in hostname)
        ):
            return hostname.removesuffix(".")
    except ValueError:
        pass
    return None


class _PageHTMLParser(HTMLParser):
    """Structured stdlib HTML parser for deterministic SEO + GEO signal extraction."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_chunks: list[str] = []
        self.meta_description: str = ""
        self.meta_robots: str = ""
        self.canonical_href: str = ""
        self.h1_list: list[str] = []
        self.h2_list: list[str] = []
        self.h3_list: list[str] = []
        self.time_datetimes: list[str] = []
        self.json_ld_raw: list[str] = []
        self.tables: list[dict[str, Any]] = []
        self.collapsed_details_count: int = 0
        self.collapsed_details_text: list[str] = []
        self.js_shell_ids: list[str] = []
        self.body_chunks: list[str] = []
        self.post_h1_chunks: list[str] = []
        self.sections: list[dict[str, Any]] = []

        self._in_head = False
        self._head_closed = False
        self._in_body = False
        self._svg_depth = 0
        self._in_title = False
        self._title_done = False
        self._in_heading: str | None = None
        self._heading_buf: list[str] = []
        self._ignore_depth = 0
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._seen_h1 = False
        self._current_section: dict[str, Any] | None = None
        self._in_table = False
        self._table_rows = 0
        self._table_cells: list[str] = []
        self._in_cell = False
        self._cell_buf: list[str] = []
        self._collapsed_details_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}

        if tag == "head":
            self._in_head = True
        elif tag == "body":
            self._in_head = False
            self._in_body = True
        elif tag == "svg":
            self._svg_depth += 1

        element_id = attr_map.get("id", "").strip().lower()
        if element_id in JS_SHELL_IDS:
            self.js_shell_ids.append(element_id)

        if tag == "script":
            script_type = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            if script_type == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_buf = []
            self._ignore_depth += 1
            return

        if tag in IGNORED_TEXT_TAGS:
            self._ignore_depth += 1
            return

        if self._ignore_depth > 0:
            return

        if tag == "title":
            if (
                not self._in_body
                and not self._head_closed
                and self._svg_depth == 0
                and not self._title_done
            ):
                self._in_title = True
        elif tag == "meta":
            name = attr_map.get("name", "").strip().lower()
            content = _normalize_space(attr_map.get("content", ""))
            if name == "description" and content and not self.meta_description:
                self.meta_description = content
            elif name == "robots" and content:
                self.meta_robots = (
                    f"{self.meta_robots}, {content}" if self.meta_robots else content
                )
        elif tag == "link":
            rels = {r.strip().lower() for r in attr_map.get("rel", "").split()}
            if "canonical" in rels and attr_map.get("href"):
                self.canonical_href = attr_map["href"].strip()
        elif tag == "time":
            dt = attr_map.get("datetime", "").strip()
            if dt:
                self.time_datetimes.append(dt)
        elif tag in ("h1", "h2", "h3"):
            self._in_heading = tag
            self._heading_buf = []
        elif tag == "table":
            self._in_table = True
            self._table_rows = 0
            self._table_cells = []
        elif tag == "tr" and self._in_table:
            self._table_rows += 1
        elif tag in ("td", "th") and self._in_table:
            self._in_cell = True
            self._cell_buf = []
        elif tag == "details":
            if "open" not in attr_map:
                self._collapsed_details_depth += 1
                self.collapsed_details_count += 1

        if tag in BLOCK_TAGS:
            self._append_visible_sep()

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script":
            if self._in_json_ld:
                raw = "".join(self._json_ld_buf).strip()
                if raw:
                    self.json_ld_raw.append(raw)
                self._in_json_ld = False
                self._json_ld_buf = []
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return

        if tag in IGNORED_TEXT_TAGS:
            if self._ignore_depth > 0:
                self._ignore_depth -= 1
            return

        if self._ignore_depth > 0:
            return

        if tag == "title":
            if self._in_title:
                self._in_title = False
                self._title_done = True
        elif tag in ("h1", "h2", "h3") and self._in_heading == tag:
            heading_text = _normalize_space("".join(self._heading_buf))
            if heading_text:
                if tag == "h1":
                    self.h1_list.append(heading_text)
                    self._seen_h1 = True
                elif tag == "h2":
                    self.h2_list.append(heading_text)
                    self._current_section = {"heading": heading_text, "chunks": []}
                    self.sections.append(self._current_section)
                elif tag == "h3":
                    self.h3_list.append(heading_text)
            self._in_heading = None
            self._heading_buf = []
        elif tag in ("td", "th") and self._in_cell:
            cell_text = _normalize_space("".join(self._cell_buf))
            if cell_text:
                self._table_cells.append(cell_text)
            self._in_cell = False
            self._cell_buf = []
        elif tag == "table" and self._in_table:
            self.tables.append(
                {
                    "rows": self._table_rows,
                    "cells": self._table_cells,
                    "text": " ".join(self._table_cells),
                }
            )
            self._in_table = False
            self._table_rows = 0
            self._table_cells = []
        elif tag == "details" and self._collapsed_details_depth > 0:
            self._collapsed_details_depth -= 1
        elif tag == "head":
            self._in_head = False
            self._head_closed = True
        elif tag == "svg" and self._svg_depth > 0:
            self._svg_depth -= 1

        if tag in BLOCK_TAGS:
            self._append_visible_sep()

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_buf.append(data)
            return
        if self._ignore_depth > 0:
            return
        if self._in_title:
            self.title_chunks.append(data)
            return
        if self._in_head:
            return

        if self._in_heading is not None:
            self._heading_buf.append(data)
        if self._in_cell:
            self._cell_buf.append(data)
        if self._collapsed_details_depth > 0:
            self.collapsed_details_text.append(data)

        self.body_chunks.append(data)
        if self._seen_h1 and self._in_heading != "h1":
            self.post_h1_chunks.append(data)
        if self._current_section is not None and self._in_heading != "h2":
            self._current_section["chunks"].append(data)

    def _append_visible_sep(self) -> None:
        self.body_chunks.append("\n")
        if self._seen_h1:
            self.post_h1_chunks.append("\n")
        if self._current_section is not None:
            self._current_section["chunks"].append("\n")


def parse_robots_txt(content: str) -> dict[str, Any]:
    """Parse robots.txt and determine AI and search crawler permissions for root URL."""
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, str]] = []
    sitemaps: list[str] = []

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            if current_agents:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            continue
        if ":" not in line:
            continue
        field, value = line.split(":", 1)
        field_lower = field.strip().lower()
        val = value.strip()
        if field_lower == "user-agent":
            if current_rules:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            if val:
                current_agents.append(val.lower())
        elif field_lower in ("allow", "disallow"):
            if current_agents:
                current_rules.append((field_lower, val))
        elif field_lower == "sitemap" and val:
            sitemaps.append(val)

    if current_agents:
        groups.append((current_agents, current_rules))

    def _evaluate_root(crawler_name: str) -> str:
        target = crawler_name.lower()
        matched_named_group = False
        exact_rules: list[tuple[str, str]] = []
        wildcard_rules: list[tuple[str, str]] = []
        for agents, rules in groups:
            if target in agents:
                matched_named_group = True
                exact_rules.extend(rules)
            elif "*" in agents:
                wildcard_rules.extend(rules)
        applicable = exact_rules if matched_named_group else wildcard_rules
        if not applicable:
            return "allowed"
        best_len = -1
        best_action = "allowed"
        for directive, path_pattern in applicable:
            if path_pattern == "":
                continue
            if path_pattern in ("/", "/*"):
                match_len = len(path_pattern)
                action = "allowed" if directive == "allow" else "blocked"
                if match_len > best_len or (
                    match_len == best_len and action == "allowed"
                ):
                    best_len = match_len
                    best_action = action
        return best_action

    crawler_status = {bot: _evaluate_root(bot) for bot in AI_CRAWLERS}
    blocked = [bot for bot, state in crawler_status.items() if state == "blocked"]
    return {
        "present": True,
        "scope": "root_url_only",
        "crawler_status": crawler_status,
        "blocked_crawlers": blocked,
        "sitemaps": sitemaps,
    }


def parse_sitemap_xml(content: str) -> dict[str, Any]:
    """Parse sitemap.xml safely with stdlib ElementTree."""
    if XML_UNSAFE_DECL_RE.search(content):
        return {
            "present": True,
            "valid": False,
            "error": "DOCTYPE and ENTITY declarations are not allowed in sitemap XML.",
            "url_count": 0,
            "lastmod_count": 0,
        }
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, ValueError, RecursionError, MemoryError) as exc:
        return {
            "present": True,
            "valid": False,
            "error": str(exc),
            "url_count": 0,
            "lastmod_count": 0,
        }

    loc_count = 0
    lastmod_count = 0
    for elem in root.iter():
        local_name = elem.tag.rsplit("}", 1)[-1].lower()
        if local_name == "loc" and (elem.text or "").strip():
            loc_count += 1
        elif local_name == "lastmod" and (elem.text or "").strip():
            lastmod_count += 1
    return {
        "present": True,
        "valid": True,
        "error": None,
        "url_count": loc_count,
        "lastmod_count": lastmod_count,
    }


def parse_llms_txt(content: str) -> dict[str, Any]:
    """Inspect llms.txt as a provisional agent-discovery signal."""
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
    has_heading = any(ln.startswith("#") for ln in lines)
    link_count = len(re.findall(r"https?://[^\s)>\]]+", content))
    return {
        "present": True,
        "non_empty": bool(lines),
        "has_heading": has_heading,
        "link_count": link_count,
        "evidence_status": "provisional_unverified_lever",
    }


def _extract_json_ld_objects(raw_blocks: list[str]) -> tuple[list[dict[str, Any]], int]:
    objects: list[dict[str, Any]] = []
    malformed = 0

    def _collect(node: Any) -> None:
        if isinstance(node, dict):
            graph = node.get("@graph")
            if isinstance(graph, list):
                for item in graph:
                    _collect(item)
            objects.append(node)
        elif isinstance(node, list):
            for item in node:
                _collect(item)

    for raw in raw_blocks:
        try:
            parsed = json.loads(raw)
        except (ValueError, RecursionError):
            malformed += 1
            continue
        _collect(parsed)
    return objects, malformed


def _classify_same_as(urls: list[str]) -> dict[str, list[str]]:
    domains = {
        "knowledge_graph_or_wiki": (
            "wikidata.org",
            "wikipedia.org",
            "g.co",
            "kg.google",
            "kg.google.com",
        ),
        "regulatory_or_licensing": ("sec.gov", "finra.org", "napfa.org", "cfp.net"),
        "business_profile_or_directory": (
            "google.com",
            "g.page",
            "yelp.com",
            "bbb.org",
            "g2.com",
            "capterra.com",
            "clutch.co",
            "trustpilot.com",
        ),
        "video_or_social_proof": (
            "youtube.com",
            "youtu.be",
            "linkedin.com",
            "x.com",
            "twitter.com",
            "podcasts.apple.com",
            "spotify.com",
        ),
    }
    buckets: dict[str, list[str]] = {label: [] for label in (*domains, "other")}
    for url in urls:
        host = _http_hostname(url)
        if host:
            for label, allowed in domains.items():
                if any(host == domain or host.endswith("." + domain) for domain in allowed):
                    buckets[label].append(url)
                    break
            else:
                buckets["other"].append(url)
        else:
            buckets["other"].append(url)
    return buckets


def _is_question_heading(heading: str) -> bool:
    stripped = heading.strip()
    if not stripped:
        return False
    if stripped.endswith("?"):
        return True
    first_word = WORD_RE.findall(stripped.lower())
    return bool(first_word and first_word[0] in QUESTION_STARTERS)


def _brand_category_adjacent(
    body_text: str, brand: str | None, category: str | None, window: int = 15
) -> bool | None:
    if not brand or not category:
        return None
    tokens = [w.lower() for w in _words(body_text)]
    brand_tokens = [w.lower() for w in _words(brand)]
    cat_tokens = [w.lower() for w in _words(category)]
    if not brand_tokens or not cat_tokens:
        return None

    def _positions(seq: list[str], sub: list[str]) -> list[int]:
        pos: list[int] = []
        sub_len = len(sub)
        for idx in range(len(seq) - sub_len + 1):
            if seq[idx : idx + sub_len] == sub:
                pos.append(idx)
        return pos

    b_pos = _positions(tokens, brand_tokens)
    c_pos = _positions(tokens, cat_tokens)
    b_idx = c_idx = 0
    while b_idx < len(b_pos) and c_idx < len(c_pos):
        bp, cp = b_pos[b_idx], c_pos[c_idx]
        if abs(bp - cp) <= window:
            return True
        if bp < cp:
            b_idx += 1
        else:
            c_idx += 1
    return False


def audit_html_page(
    html_text: str,
    page_label: str,
    *,
    brand: str | None = None,
    category: str | None = None,
    competitors: list[str] | None = None,
) -> dict[str, Any]:
    """Audit a single HTML document for SEO + GEO crawlability, structure, and entity signals."""
    parser = _PageHTMLParser()
    parser.feed(html_text)
    parser.close()

    title = _normalize_space("".join(parser.title_chunks))
    body_text = "\n".join(
        line.strip() for line in "".join(parser.body_chunks).splitlines() if line.strip()
    )
    body_words = _words(body_text)
    body_word_count = len(body_words)

    post_h1_text = _normalize_space("".join(parser.post_h1_chunks))
    opening_words = _words(post_h1_text if post_h1_text else body_text)
    quick_answer_window = " ".join(opening_words[:60])

    h1_primary = parser.h1_list[0] if parser.h1_list else ""
    title_tokens = {w.lower() for w in _words(title) if len(w) > 2}
    h1_tokens = {w.lower() for w in _words(h1_primary) if len(w) > 2}
    title_h1_overlap = (
        len(title_tokens & h1_tokens) / max(1, len(h1_tokens))
        if (title_tokens and h1_tokens)
        else 0.0
    )

    question_h2s = [h for h in parser.h2_list if _is_question_heading(h)]
    section_word_counts = [
        {"heading": sec["heading"], "words": len(_words(" ".join(sec["chunks"])))}
        for sec in parser.sections
    ]
    standalone_sections = [
        sec for sec in section_word_counts if 120 <= sec["words"] <= 400
    ]

    sentences = [s.strip() for s in SENTENCE_SPLIT_RE.split(body_text) if s.strip()]
    fact_dated_sentences = [
        s for s in sentences if NUMBER_TOKEN_RE.search(s) and DATE_TOKEN_RE.search(s)
    ]

    comp_list = [c.strip() for c in (competitors or []) if c.strip()]
    tables_with_rows = [t for t in parser.tables if t["rows"] >= 2 and t["cells"]]
    competitor_table_matches: list[str] = []
    if comp_list and tables_with_rows:
        combined_table_text = " ".join(t["text"].lower() for t in tables_with_rows)
        competitor_table_matches = [
            comp for comp in comp_list if comp.lower() in combined_table_text
        ]

    json_ld_objects, malformed_json_ld = _extract_json_ld_objects(parser.json_ld_raw)
    schema_types: list[str] = []
    same_as_urls: list[str] = []
    area_served: list[str] = []
    schema_dates: list[str] = []

    for obj in json_ld_objects:
        raw_type = obj.get("@type")
        if isinstance(raw_type, str):
            schema_types.append(raw_type)
        elif isinstance(raw_type, list):
            schema_types.extend(str(t) for t in raw_type if isinstance(t, str))

        raw_same_as = obj.get("sameAs")
        if isinstance(raw_same_as, str) and raw_same_as.strip():
            same_as_urls.append(raw_same_as.strip())
        elif isinstance(raw_same_as, list):
            same_as_urls.extend(
                u.strip() for u in raw_same_as if isinstance(u, str) and u.strip()
            )

        raw_area = obj.get("areaServed")
        if isinstance(raw_area, str) and raw_area.strip():
            area_served.append(raw_area.strip())
        elif isinstance(raw_area, dict):
            name = raw_area.get("name")
            if isinstance(name, str) and name.strip():
                area_served.append(name.strip())
        elif isinstance(raw_area, list):
            for entry in raw_area:
                if isinstance(entry, str) and entry.strip():
                    area_served.append(entry.strip())
                elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                    area_served.append(entry["name"].strip())

        for key in ("dateModified", "datePublished"):
            val = obj.get(key)
            if isinstance(val, str) and val.strip():
                schema_dates.append(val.strip())

    schema_types = sorted(set(schema_types))
    same_as_urls = sorted(set(same_as_urls))
    area_served = sorted(set(area_served))
    schema_dates = sorted(set(schema_dates))
    same_as_buckets = _classify_same_as(same_as_urls)
    has_corroboration = any(
        urls for label, urls in same_as_buckets.items() if label != "other"
    )

    visible_freshness = bool(FRESHNESS_TEXT_RE.search(body_text))
    has_freshness = bool(visible_freshness or parser.time_datetimes or schema_dates)

    has_faq_schema = "FAQPage" in schema_types
    has_faq_heading = any(
        "faq" in h.lower() or "frequently asked" in h.lower()
        for h in (parser.h2_list + parser.h3_list)
    )
    has_visible_faq = has_faq_heading or len(question_h2s) >= 2

    robots_lower = parser.meta_robots.lower()
    is_noindex = "noindex" in robots_lower
    is_js_shell = bool(parser.js_shell_ids and body_word_count < 40)
    brand_adjacent = _brand_category_adjacent(body_text, brand, category)

    checks: dict[str, bool] = {
        "indexable_html": not is_noindex,
        "non_js_shell_html": not is_js_shell and body_word_count >= 40,
        "title_and_single_h1": bool(title) and len(parser.h1_list) == 1,
        "title_h1_aligned": title_h1_overlap >= 0.4,
        "meta_description_present": bool(parser.meta_description),
        "canonical_present": bool(parser.canonical_href),
        "front_loaded_quick_answer": len(opening_words) >= 25
        and len(quick_answer_window) >= 100,
        "question_h2_structure": len(question_h2s) >= 1,
        "standalone_h2_sections": len(standalone_sections) >= 1,
        "dated_numeric_claims": len(fact_dated_sentences) >= 1,
        "plain_html_comparison_table": len(tables_with_rows) >= 1,
        "visible_faq_structure": has_visible_faq and parser.collapsed_details_count == 0,
        "valid_json_ld": bool(json_ld_objects) and malformed_json_ld == 0,
        "entity_same_as_corroboration": has_corroboration,
        "freshness_signal": has_freshness,
    }
    if brand_adjacent is not None:
        checks["brand_category_adjacent"] = brand_adjacent
    if comp_list:
        checks["competitor_named_in_table"] = len(competitor_table_matches) >= 1

    findings: list[dict[str, Any]] = []

    def _add_finding(
        fid: str,
        category_name: str,
        lens: str,
        severity: str,
        summary: str,
        commercial_impact: str,
        scope_trade: str,
        requires_human: bool = False,
        *,
        action_priority: str = "do_now",
    ) -> None:
        findings.append(
            {
                "id": fid,
                "page": page_label,
                "category": category_name,
                "lens": lens,
                "severity": severity,
                "evidence_layer": "observed_html",
                "summary": summary,
                "commercial_impact": commercial_impact,
                "scope_trade": scope_trade,
                "action_priority": action_priority,
                "requires_human_verification": requires_human,
            }
        )

    if is_noindex:
        _add_finding(
            "meta_noindex",
            "crawler_readability",
            "seo_geo",
            "critical",
            f"Page `{page_label}` declares `noindex` in meta robots (`{parser.meta_robots}`).",
            "Prevents search engines and retrieval-backed AI assistants from indexing this commercial page.",
            "Do Now: confirm whether this page should be indexed before spending effort on copy or schema.",
            requires_human=True,
        )
    if is_js_shell or body_word_count < 40:
        _add_finding(
            "js_only_or_thin_html",
            "crawler_readability",
            "seo_geo",
            "critical",
            f"Page `{page_label}` exposes only {body_word_count} visible raw-HTML words"
            + (
                f" with JS shell container(s) {parser.js_shell_ids}"
                if parser.js_shell_ids
                else ""
            )
            + ".",
            "Many search and AI crawlers inspect raw HTML without executing JavaScript; empty shells cannot be quoted.",
            "Do Now: ship server-rendered or statically pre-rendered HTML for core commercial pages.",
        )
    if not title or len(parser.h1_list) != 1:
        _add_finding(
            "title_or_h1_defect",
            "query_alignment",
            "seo_geo",
            "high",
            f"Page `{page_label}` has title length {len(title)} and {len(parser.h1_list)} H1 tag(s).",
            "Weak title and H1 structure reduces query-match retrieval across both traditional search and AI answers.",
            "Do Now: align one explicit H1 and title to the buyer's core commercial search phrase.",
        )
    elif title_h1_overlap < 0.4:
        _add_finding(
            "title_h1_mismatch",
            "query_alignment",
            "seo_geo",
            "medium",
            f"Page `{page_label}` title and H1 share low keyword overlap ({title_h1_overlap:.0%}).",
            "Misaligned headline and title blur the primary retrieval topic.",
            "Do Now: tighten title and H1 wording around the same buyer query.",
        )
    if not parser.meta_description:
        _add_finding(
            "missing_meta_description",
            "query_alignment",
            "seo_geo",
            "low",
            f"Page `{page_label}` is missing a meta description.",
            "Reduces snippet clarity in search results feeding AI retrieval.",
            "Defer behind crawlability and core chunk-structure fixes.",
            action_priority="defer",
        )
    if not parser.canonical_href:
        _add_finding(
            "missing_canonical",
            "crawler_readability",
            "seo_geo",
            "low",
            f"Page `{page_label}` has no `<link rel=\"canonical\">` tag.",
            "Risks duplicate-URL fragmentation across tracking parameters or path variants.",
            "Do Now on key commercial templates via head configuration.",
        )
    if not checks["front_loaded_quick_answer"]:
        _add_finding(
            "missing_quick_answer",
            "citation_shape",
            "geo",
            "high",
            f"Page `{page_label}` lacks a clear front-loaded quick answer immediately after H1.",
            "Opening passages carry a disproportionate share of retrieved citations; buried answers are skipped.",
            "Do Now: place a concise, factual 40-to-80-word answer directly under the H1 on buyer-intent pages.",
        )
    if not checks["question_h2_structure"]:
        _add_finding(
            "missing_question_h2",
            "citation_shape",
            "geo",
            "medium",
            f"Page `{page_label}` has no question-formatted H2 headings.",
            "Literal buyer-question headings help retrieval systems match section chunks to assistant prompts.",
            "Do Now on core service and comparison pages; defer on purely navigational pages.",
        )
    if not checks["standalone_h2_sections"]:
        _add_finding(
            "missing_standalone_sections",
            "citation_shape",
            "geo",
            "medium",
            f"Page `{page_label}` has no H2 sections in the 120-to-400-word standalone chunk range.",
            "Overly thin or monolithic blocks extract poorly as self-contained cited answers.",
            "Do Now on highest-value commercial pages; avoid rewriting low-intent archive pages.",
        )
    if not checks["dated_numeric_claims"]:
        _add_finding(
            "missing_dated_numeric_claims",
            "citation_shape",
            "geo",
            "medium",
            f"Page `{page_label}` has no sentences pairing specific numeric evidence with a date or year.",
            "Generic claims without verifiable numbers and dates are less likely to be cited over corroborated sources.",
            "Do Now using only verified facts from first-party records; never invent metrics.",
            requires_human=True,
        )
    if not checks["plain_html_comparison_table"]:
        _add_finding(
            "missing_comparison_table",
            "citation_shape",
            "seo_geo",
            "low",
            f"Page `{page_label}` contains no plain-HTML comparison `<table>`.",
            "Structured tables improve factual comparison extraction for 'best X' and 'X vs Y' buyer prompts.",
            "Defer unless this page targets comparison or alternatives intent.",
            action_priority="defer",
        )
    elif comp_list and not competitor_table_matches:
        _add_finding(
            "competitors_absent_from_table",
            "citation_shape",
            "seo_geo",
            "medium",
            f"Page `{page_label}` has HTML table(s) but names none of the target competitors ({', '.join(comp_list)}).",
            "Misses direct comparison relevance for buyer prompts contrasting named alternatives.",
            "Do Now on dedicated comparison pages only, with factual verified attributes.",
            requires_human=True,
        )
    if parser.collapsed_details_count > 0:
        _add_finding(
            "collapsed_faq_details",
            "citation_shape",
            "seo_geo",
            "medium",
            f"Page `{page_label}` hides content inside {parser.collapsed_details_count} collapsed `<details>` block(s).",
            "Keep buyer-intent FAQ answers visible in plain HTML rather than collapsed behind interactions.",
            "Do Now: render key FAQ answers in plain visible HTML or open blocks.",
        )
    elif not has_visible_faq:
        _add_finding(
            "missing_faq_section",
            "citation_shape",
            "seo_geo",
            "low",
            f"Page `{page_label}` has no visible FAQ heading or multi-question section.",
            "Misses structured objection-handling queries buyers ask search engines and assistants before converting.",
            "Do Now on primary offer pages with 4-to-8 real buyer objections.",
        )
    if malformed_json_ld > 0:
        _add_finding(
            "malformed_json_ld",
            "entity_and_corroboration",
            "seo_geo",
            "high",
            f"Page `{page_label}` contains {malformed_json_ld} malformed JSON-LD `<script>` block(s).",
            "Invalid JSON-LD is silently discarded by parsers, breaking entity disambiguation.",
            "Do Now: fix JSON-LD syntax and validate in CI before deploy.",
        )
    elif not json_ld_objects:
        _add_finding(
            "missing_json_ld",
            "entity_and_corroboration",
            "seo_geo",
            "medium",
            f"Page `{page_label}` has no JSON-LD structured data.",
            "Leaves entity type, organization identity, and service scope ambiguous to knowledge graphs.",
            "Do Now: add clean Organization, Service, and FAQPage JSON-LD in server-rendered HTML.",
        )
    if not has_corroboration:
        _add_finding(
            "missing_same_as_corroboration",
            "entity_and_corroboration",
            "seo_geo",
            "high",
            f"Page `{page_label}` has no `sameAs` entity corroboration links in JSON-LD.",
            "Without links to trusted external records (Wikidata, Google Business Profile, LinkedIn, licensing registries), entity corroboration stays weak.",
            "Do Now: connect verified external profiles via `sameAs` and build real third-party corroboration assets.",
            requires_human=True,
        )
    if not area_served:
        _add_finding(
            "missing_area_served",
            "entity_and_corroboration",
            "seo_geo",
            "low",
            f"Page `{page_label}` does not declare `areaServed` in JSON-LD.",
            "Weakens local and regional intent disambiguation for geo-qualified buyer prompts.",
            "Do Now for local and regional service businesses.",
        )
    if not has_freshness:
        _add_finding(
            "missing_freshness_date",
            "freshness",
            "seo_geo",
            "medium",
            f"Page `{page_label}` shows no visible Updated/Reviewed date, `<time datetime>`, or schema `dateModified`.",
            "Stale or undated pages lose freshness signals on competitive buyer queries.",
            "Do Now: display genuine last-reviewed dates tied to real content reviews (never fake timestamps).",
        )
    if brand_adjacent is False:
        _add_finding(
            "brand_category_not_adjacent",
            "citation_shape",
            "seo_geo",
            "medium",
            f"Page `{page_label}` does not mention brand `{brand}` within 15 words of category `{category}`.",
            "Weakens explicit entity-to-category association in retrieved passages.",
            "Do Now: state brand and core category together clearly in the opening answer capsule.",
        )

    return {
        "page": page_label,
        "title": title,
        "h1": parser.h1_list,
        "headings": parser.h1_list + parser.h2_list + parser.h3_list,
        "h2_count": len(parser.h2_list),
        "question_h2_count": len(question_h2s),
        "standalone_section_count": len(standalone_sections),
        "body_text": body_text,
        "body_word_count": body_word_count,
        "dated_numeric_sentence_count": len(fact_dated_sentences),
        "table_count": len(tables_with_rows),
        "competitor_table_matches": competitor_table_matches,
        "collapsed_details_count": parser.collapsed_details_count,
        "schema_types": schema_types,
        "faq_schema_present": has_faq_schema,
        "malformed_json_ld": malformed_json_ld,
        "same_as_urls": same_as_urls,
        "same_as_buckets": same_as_buckets,
        "area_served": area_served,
        "freshness_detected": has_freshness,
        "brand_category_adjacent": brand_adjacent,
        "checks": checks,
        "findings": findings,
    }


def load_citations_evidence(citations_path: Path | None) -> dict[str, Any]:
    """Load and strictly partition observed AI-assistant citations vs unverified claims."""
    if citations_path is None:
        return {
            "source_provided": False,
            "observed_at": None,
            "counts": {
                "CITED": 0,
                "MENTIONED": 0,
                "ABSENT": 0,
                "NOT_OBSERVED": 1,
            },
            "verified_entries": [],
            "unverified_claims": [
                {
                    "query": "All target buyer-intent queries",
                    "engine": "not_run",
                    "claimed_status": "NOT_OBSERVED",
                    "reason": "No citations observation file was supplied; live AI-assistant visibility is NOT_OBSERVED.",
                }
            ],
            "not_observed_count": 1,
        }

    if not citations_path.is_file():
        raise Refusal(f"Citations file does not exist: {citations_path}")

    citations_text = _read_bounded_text(citations_path, MAX_AUX_BYTES)
    try:
        raw = json.loads(citations_text)
    except json.JSONDecodeError as exc:
        raise Refusal(
            f"Malformed citations JSON at line {exc.lineno}, column {exc.colno}."
        ) from exc
    except (ValueError, RecursionError) as exc:
        raise Refusal(
            "Malformed citations JSON: a number or nesting depth exceeds decoder limits."
        ) from exc

    if not isinstance(raw, dict):
        raise Refusal("Citations JSON root must be an object with an 'entries' list.")
    entries = raw.get("entries")
    if not isinstance(entries, list):
        raise Refusal("Citations JSON must include an 'entries' list.")

    observed_at = raw.get("observed_at")
    if observed_at is not None and not (
        isinstance(observed_at, str) and _is_iso_8601(observed_at)
    ):
        raise Refusal("Citations 'observed_at' must be an ISO-8601 date string when set.")

    counts = {"CITED": 0, "MENTIONED": 0, "ABSENT": 0, "NOT_OBSERVED": 0}
    verified_entries: list[dict[str, Any]] = []
    unverified_claims: list[dict[str, Any]] = []

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise Refusal(f"Citations entry #{idx} must be an object.")
        query = entry.get("query")
        engine = entry.get("engine")
        status = entry.get("status")
        if not isinstance(query, str) or not query.strip():
            raise Refusal(f"Citations entry #{idx} requires a non-empty string 'query'.")
        if not isinstance(engine, str) or not engine.strip():
            raise Refusal(f"Citations entry #{idx} requires a non-empty string 'engine'.")
        if not isinstance(status, str) or status not in ALLOWED_CITATION_STATUSES:
            raise Refusal(
                f"Citations entry #{idx} has invalid status {status!r}; allowed: {sorted(ALLOWED_CITATION_STATUSES)}"
            )

        verified_by_human = entry.get("verified_by_human", False)
        if not isinstance(verified_by_human, bool):
            raise Refusal(
                f"Citations entry #{idx} field 'verified_by_human' must be a boolean."
            )

        raw_urls = entry.get("cited_urls", [])
        if not isinstance(raw_urls, list) or not all(isinstance(u, str) for u in raw_urls):
            raise Refusal(
                f"Citations entry #{idx} field 'cited_urls' must be a list of URL strings."
            )
        valid_urls = [url.strip() for url in raw_urls if _http_hostname(url.strip())]

        raw_competitors = entry.get("competitors_cited", [])
        if not isinstance(raw_competitors, list) or not all(
            isinstance(c, str) for c in raw_competitors
        ):
            raise Refusal(
                f"Citations entry #{idx} field 'competitors_cited' must be a list of strings."
            )

        evidence_note = entry.get("evidence_note", "")
        if not isinstance(evidence_note, str):
            raise Refusal(
                f"Citations entry #{idx} field 'evidence_note' must be a string."
            )

        if status == "NOT_OBSERVED":
            counts["NOT_OBSERVED"] += 1
            unverified_claims.append(
                {
                    "query": query.strip(),
                    "engine": engine.strip(),
                    "claimed_status": "NOT_OBSERVED",
                    "reason": evidence_note.strip() or "Prompt check not yet observed.",
                }
            )
            continue

        if status == "CITED" and (not valid_urls or not verified_by_human):
            reasons = []
            if not valid_urls:
                reasons.append("missing valid http/https cited_urls")
            if not verified_by_human:
                reasons.append("not human-verified")
            unverified_claims.append(
                {
                    "query": query.strip(),
                    "engine": engine.strip(),
                    "claimed_status": "CITED",
                    "reason": "Demoted from verified CITED: " + "; ".join(reasons) + ".",
                }
            )
            continue

        if not verified_by_human:
            unverified_claims.append(
                {
                    "query": query.strip(),
                    "engine": engine.strip(),
                    "claimed_status": status,
                    "reason": f"Demoted from verified {status}: verified_by_human is false.",
                }
            )
            continue

        counts[status] += 1
        verified_entries.append(
            {
                "query": query.strip(),
                "engine": engine.strip(),
                "status": status,
                "cited_urls": valid_urls,
                "competitors_cited": [c.strip() for c in raw_competitors if c.strip()],
                "evidence_note": evidence_note.strip(),
                "verified_by_human": True,
            }
        )

    if not entries:
        counts["NOT_OBSERVED"] = 1
        unverified_claims.append(
            {
                "query": "All target buyer-intent queries",
                "engine": "not_run",
                "claimed_status": "NOT_OBSERVED",
                "reason": "Citations file contained zero entries; live AI-assistant visibility is NOT_OBSERVED.",
            }
        )

    return {
        "source_provided": True,
        "observed_at": observed_at,
        "counts": counts,
        "verified_entries": verified_entries,
        "unverified_claims": unverified_claims,
        "not_observed_count": counts["NOT_OBSERVED"],
    }


def _discover_html_files(target: Path) -> list[Path]:
    if target.is_file():
        if target.suffix.lower() not in (".html", ".htm"):
            raise Refusal(
                f"Single-file target must be .html or .htm, got: {target.name}"
            )
        return [target]

    root = target.resolve()
    files: list[Path] = []
    for candidate in root.rglob("*"):
        if candidate.suffix.lower() in (".html", ".htm") and candidate.is_file():
            if not _is_within_root(candidate, root):
                continue
            files.append(candidate)
            if len(files) > MAX_PAGES:
                raise Refusal(f"Directory exceeds maximum page limit ({MAX_PAGES}).")
    if not files:
        raise Refusal(f"No .html or .htm files found under target: {target}")
    return sorted(files)


def _evaluate_site_files(
    robots_text: str | None,
    sitemap_text: str | None,
    llms_text: str | None,
    *,
    is_single_file: bool,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Parse robots.txt, sitemap.xml, and llms.txt and return checks/findings."""
    site_checks: list[dict[str, Any]] = []
    site_findings: list[dict[str, Any]] = []
    not_observed_items: list[str] = []

    if is_single_file:
        robots_info: dict[str, Any] = {"present": False, "status": "NOT_OBSERVED"}
        sitemap_info: dict[str, Any] = {"present": False, "status": "NOT_OBSERVED"}
        llms_info: dict[str, Any] = {
            "present": False,
            "status": "NOT_OBSERVED",
            "evidence_status": "provisional_unverified_lever",
        }
        not_observed_items.append(
            "Site-root files (robots.txt, sitemap.xml, llms.txt) not observed in single-file mode"
        )
        return robots_info, sitemap_info, llms_info, site_checks, site_findings, not_observed_items

    if robots_text is not None:
        robots_info = parse_robots_txt(robots_text)
        blocked = robots_info["blocked_crawlers"]
        site_checks.append(
            {
                "id": "robots_allows_crawlers",
                "lens": "seo_geo",
                "status": "failed" if blocked else "passed",
                "scored": True,
                "weight": 10,
            }
        )
        if blocked:
            site_findings.append(
                {
                    "id": "robots_blocks_ai_crawlers",
                    "page": "robots.txt",
                    "category": "crawler_readability",
                    "lens": "seo_geo",
                    "severity": "critical",
                    "evidence_layer": "observed_site_file",
                    "summary": f"`robots.txt` blocks the root URL for AI/search crawler(s): {', '.join(blocked)}.",
                    "commercial_impact": "An explicit root block prevents retrieval of that URL. Individual page access needs separate verification.",
                    "action_priority": "do_now",
                    "scope_trade": "Do Now: verify intentional bot policy and unblock search-retrieval crawlers before content work.",
                    "requires_human_verification": True,
                }
            )
    else:
        robots_info = {"present": False, "status": "NOT_OBSERVED"}
        not_observed_items.append("robots.txt absent from target")

    if sitemap_text is not None:
        sitemap_info = parse_sitemap_xml(sitemap_text)
        is_valid_nonempty = bool(sitemap_info["valid"] and sitemap_info["url_count"] > 0)
        site_checks.append(
            {
                "id": "sitemap_valid_nonempty",
                "lens": "seo_geo",
                "status": "passed" if is_valid_nonempty else "failed",
                "scored": True,
                "weight": 5,
            }
        )
        if not sitemap_info["valid"]:
            site_findings.append(
                {
                    "id": "sitemap_malformed",
                    "page": "sitemap.xml",
                    "category": "crawler_readability",
                    "lens": "seo_geo",
                    "severity": "high",
                    "evidence_layer": "observed_site_file",
                    "summary": f"`sitemap.xml` failed XML parsing: {sitemap_info['error']}.",
                    "commercial_impact": "Malformed sitemaps degrade URL discovery and freshness signaling.",
                    "action_priority": "do_now",
                    "scope_trade": "Do Now: repair XML sitemap generation.",
                    "requires_human_verification": False,
                }
            )
        elif sitemap_info["url_count"] == 0:
            site_findings.append(
                {
                    "id": "sitemap_empty",
                    "page": "sitemap.xml",
                    "category": "crawler_readability",
                    "lens": "seo_geo",
                    "severity": "medium",
                    "evidence_layer": "observed_site_file",
                    "summary": "`sitemap.xml` contains zero `<loc>` URLs.",
                    "commercial_impact": "Offers no URL inventory for crawl prioritization.",
                    "action_priority": "do_now",
                    "scope_trade": "Do Now: publish valid commercial URLs with accurate `<lastmod>` dates.",
                    "requires_human_verification": False,
                }
            )
    else:
        sitemap_info = {"present": False, "status": "NOT_OBSERVED"}
        not_observed_items.append("sitemap.xml absent from target")

    if llms_text is not None:
        llms_info = parse_llms_txt(llms_text)
    else:
        llms_info = {
            "present": False,
            "evidence_status": "provisional_unverified_lever",
        }
        site_findings.append(
            {
                "id": "llms_txt_absent",
                "page": "llms.txt",
                "category": "crawler_readability",
                "lens": "geo",
                "severity": "info",
                "evidence_layer": "observed_site_file",
                "summary": "`llms.txt` is not present (provisional agent-discovery lever, unproven ranking impact).",
                "commercial_impact": "Low-effort machine-readable index for agent tools, but not a proven citation guarantee.",
                "action_priority": "defer",
                "scope_trade": "Defer behind raw-HTML readability, citation shape, and third-party corroboration.",
                "requires_human_verification": False,
            }
        )

    return robots_info, sitemap_info, llms_info, site_checks, site_findings, not_observed_items


def _audit_pages_bundle(
    *,
    raw_pages: list[tuple[str, str]],
    target_label: str,
    target_source: str,
    input_mode: str,
    robots_text: str | None,
    sitemap_text: str | None,
    llms_text: str | None,
    is_single_file: bool,
    brand: str | None,
    category: str | None,
    competitors: list[str] | None,
    citations_path: Path | None,
    profile: str,
    audit_date: str | None,
    check_cited_urls: bool,
    fetch_warnings: list[str] | None = None,
    cited_url_checker: Any = None,
) -> dict[str, Any]:
    if profile not in static_checks.VALID_PROFILES:
        raise Refusal(
            f"Unsupported profile {profile!r}; allowed: {', '.join(static_checks.VALID_PROFILES)}."
        )
    date_str = _validate_audit_date(audit_date)
    citations = load_citations_evidence(citations_path)

    (
        robots_info,
        sitemap_info,
        llms_info,
        site_checks,
        site_findings,
        not_observed_items,
    ) = _evaluate_site_files(
        robots_text, sitemap_text, llms_text, is_single_file=is_single_file
    )

    pages: list[dict[str, Any]] = []
    static_inputs: list[dict[str, Any]] = []
    seo_geo_scored_checks: list[dict[str, Any]] = list(site_checks)

    for rel_label, html_text in raw_pages:
        page_result = audit_html_page(
            html_text,
            rel_label,
            brand=brand,
            category=category,
            competitors=competitors,
        )
        static_inputs.append(
            {
                "page": rel_label,
                "html": html_text,
                "body_text": page_result["body_text"],
                "title": page_result["title"],
                "headings": page_result["headings"],
                "schema_types": page_result["schema_types"],
            }
        )
        # Drop large raw body_text from serialized page output after static checks read it
        page_clean = {k: v for k, v in page_result.items() if k != "body_text"}
        pages.append(page_clean)

        for check_key, passed in page_result["checks"].items():
            seo_geo_scored_checks.append(
                {
                    "id": f"{rel_label}:{check_key}",
                    "lens": "seo_geo",
                    "status": "passed" if passed else "failed",
                    "scored": True,
                    "weight": 5,
                }
            )

    compliance_suite = static_checks.run_static_compliance_suite(
        static_inputs, profile=profile
    )

    # Optional SSRF-guarded cited URL liveness check
    cited_url_checks: list[dict[str, Any]] = []
    cited_findings: list[dict[str, Any]] = []
    if check_cited_urls and citations["verified_entries"]:
        checker = cited_url_checker or site_fetch.check_cited_url
        seen_urls: set[str] = set()
        for entry in citations["verified_entries"]:
            for url in entry["cited_urls"]:
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                res = checker(url)
                cited_url_checks.append(res)
                if not res["alive"]:
                    cited_findings.append(
                        {
                            "id": "dead_cited_url",
                            "page": url,
                            "category": "crawler_readability",
                            "lens": "seo_geo",
                            "severity": "high",
                            "evidence_layer": "observed_live_http",
                            "summary": f"Cited URL `{url}` returned non-healthy status ({res['error']}).",
                            "commercial_impact": "AI assistants citing broken URLs send qualified buyers into 4xx/5xx dead ends.",
                            "action_priority": "do_now",
                            "scope_trade": "Do Now: restore the target page or implement a clean 301 redirect to the matching commercial page.",
                            "requires_human_verification": False,
                        }
                    )

    dynamic_not_observed = static_checks.build_not_observed_dynamic_checks(
        profile, citations_verified=bool(citations["verified_entries"])
    )

    all_score_checks = (
        seo_geo_scored_checks + compliance_suite["checks"] + dynamic_not_observed
    )
    score_summary = score_mod.summarize_score(all_score_checks)

    all_findings = (
        list(site_findings)
        + [f for page in pages for f in page["findings"]]
        + list(compliance_suite["findings"])
        + cited_findings
    )
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    all_findings.sort(
        key=lambda item: (severity_rank.get(item["severity"], 9), item["page"], item["id"])
    )

    all_same_as = sorted({u for p in pages for u in p["same_as_urls"]})
    all_areas = sorted({a for p in pages for a in p["area_served"]})
    corroboration_buckets = _classify_same_as(all_same_as)

    corroboration_gaps: list[str] = []
    if not corroboration_buckets["knowledge_graph_or_wiki"]:
        corroboration_gaps.append(
            "No Wikidata, Wikipedia, or Knowledge Graph `sameAs` links detected."
        )
    if not corroboration_buckets["business_profile_or_directory"]:
        corroboration_gaps.append(
            "No Google Business Profile or independent review directory links detected in `sameAs`."
        )
    if not corroboration_buckets["video_or_social_proof"]:
        corroboration_gaps.append(
            "No YouTube, podcast, or LinkedIn corroboration links detected in `sameAs`."
        )
    if profile == "adviser" and not corroboration_buckets["regulatory_or_licensing"]:
        corroboration_gaps.append(
            "Adviser profile: no SEC/FINRA/BrokerCheck or licensing registry link detected in `sameAs`."
        )
    if not all_areas:
        corroboration_gaps.append(
            "No `areaServed` entity metadata detected to disambiguate local vs. national commercial scope."
        )

    do_now = [
        f"[{f['severity'].upper()}] `{f['page']}` ({f['id']}): {f['scope_trade']}"
        for f in all_findings
        if f["action_priority"] == "do_now"
    ]
    if not do_now:
        do_now.append(
            "Focus execution budget on third-party corroboration, live browser privacy verification, and verified buyer-intent citation tracking."
        )

    defer_items = [
        f"[{f['severity'].upper()}] `{f['page']}` ({f['id']}): {f['scope_trade']}"
        for f in all_findings
        if f["action_priority"] == "defer"
    ]
    if not defer_items:
        defer_items.append(
            "Defer passive AI visibility dashboards and unproven shortcuts until core commercial pages pass crawlability and compliance checks."
        )

    do_not_promise = [
        "Do NOT promise #1 placement in ChatGPT, Google AI Overviews, Perplexity, or Claude.",
        "Do NOT claim causal ranking lifts from monitoring deltas alone (monitoring observes state change, not causality).",
        "Do NOT label any site 'compliant' or 'non-compliant' from automated checks; report risk tiers and confirm with counsel.",
        "Do NOT publish unverified claims or gray-hat citation blasts that create reputational or regulatory risk.",
    ]

    human_gates = [
        {
            "id": "fact_and_source_accuracy",
            "status": "pending_human_signoff",
            "label": "Human reviewer verified all numeric claims, fees, and service descriptions against approved first-party records.",
        },
        {
            "id": "citation_evidence_verified",
            "status": "pending_human_signoff",
            "label": "Observed AI-assistant checks (logged-out, dated, with URLs) are verified and strictly separated from unverified claims.",
        },
        {
            "id": "no_guaranteed_placement_language",
            "status": "pending_human_signoff",
            "label": "Confirmed zero guaranteed placement, ranking, or causal-attribution promises appear in copy or reporting.",
        },
        {
            "id": "runtime_privacy_and_browser_checks",
            "status": "pending_human_signoff",
            "label": "Acknowledged NOT_OBSERVED dynamic checks (pre-consent runtime tags, GPC, consent banner UX, mobile accessibility) before publishing.",
        },
    ]
    if profile != "general":
        human_gates.append(
            {
                "id": "regulated_disclosure_review",
                "status": "pending_human_signoff",
                "label": f"Qualified compliance reviewer signed off on `{profile}` profile claims, required disclosures, and archive trail. Not legal advice.",
            }
        )

    return {
        "schema_version": 1,
        "audit_date": date_str,
        "input_mode": input_mode,
        "target_source": target_source,
        "target_label": target_label,
        "brand": brand,
        "category": category,
        "competitors": list(competitors or []),
        "profile": profile,
        "warnings": list(fetch_warnings or []),
        "policy": {
            "guaranteed_placement_prohibited": True,
            "monitoring_proves_causality": False,
            "human_verification_required": True,
            "disclaimer": score_mod.DISCLAIMER,
        },
        "score": score_summary,
        "summary": {
            "pages_audited": len(pages),
            "passed_checks": score_summary["passed_checks"],
            "total_checks": score_summary["evaluated_checks"],
            "not_observed_static_count": len(dynamic_not_observed),
            "not_observed_count": len(not_observed_items)
            + len(dynamic_not_observed)
            + citations["not_observed_count"],
            "finding_counts": {
                sev: sum(1 for f in all_findings if f["severity"] == sev)
                for sev in ("critical", "high", "medium", "low", "info")
            },
        },
        "site_discovery": {
            "robots_txt": robots_info,
            "sitemap_xml": sitemap_info,
            "llms_txt": llms_info,
            "not_observed_items": not_observed_items,
        },
        "citations": citations,
        "cited_url_checks": cited_url_checks,
        "pages": pages,
        "compliance_static": compliance_suite,
        "not_observed_dynamic": dynamic_not_observed,
        "corroboration": {
            "same_as_urls": all_same_as,
            "same_as_buckets": corroboration_buckets,
            "area_served": all_areas,
            "gaps": corroboration_gaps,
        },
        "findings": all_findings,
        "scope_trades": {
            "do_now": do_now,
            "defer": defer_items,
            "do_not_promise": do_not_promise,
        },
        "human_verification_gates": human_gates,
    }


def audit_site(
    target_path: Path,
    *,
    brand: str | None = None,
    category: str | None = None,
    competitors: list[str] | None = None,
    citations_path: Path | None = None,
    profile: str = "general",
    audit_date: str | None = None,
    check_cited_urls: bool = False,
    cited_url_checker: Any = None,
) -> dict[str, Any]:
    """Run deterministic offline SEO + GEO + Compliance audit on a local HTML file or directory."""
    if not target_path.exists():
        raise Refusal(f"Target path does not exist: {target_path}")

    resolved_target = target_path.resolve()
    html_files = _discover_html_files(resolved_target)

    robots_text = sitemap_text = llms_text = None
    is_single_file = resolved_target.is_file()
    if not is_single_file:
        robots_path = resolved_target / "robots.txt"
        if robots_path.is_file() and _is_within_root(robots_path, resolved_target):
            robots_text = _read_bounded_text(robots_path, MAX_AUX_BYTES)
        sitemap_path = resolved_target / "sitemap.xml"
        if sitemap_path.is_file() and _is_within_root(sitemap_path, resolved_target):
            sitemap_text = _read_bounded_text(sitemap_path, MAX_AUX_BYTES)
        llms_path = resolved_target / "llms.txt"
        if llms_path.is_file() and _is_within_root(llms_path, resolved_target):
            llms_text = _read_bounded_text(llms_path, MAX_AUX_BYTES)

    raw_pages: list[tuple[str, str]] = []
    for html_file in html_files:
        rel_label = (
            html_file.name
            if is_single_file
            else html_file.relative_to(resolved_target).as_posix()
        )
        raw_pages.append((rel_label, _read_bounded_text(html_file, MAX_HTML_BYTES)))

    return _audit_pages_bundle(
        raw_pages=raw_pages,
        target_label=resolved_target.name,
        target_source=str(resolved_target),
        input_mode="offline_snapshot",
        robots_text=robots_text,
        sitemap_text=sitemap_text,
        llms_text=llms_text,
        is_single_file=is_single_file,
        brand=brand,
        category=category,
        competitors=competitors,
        citations_path=citations_path,
        profile=profile,
        audit_date=audit_date,
        check_cited_urls=check_cited_urls,
        cited_url_checker=cited_url_checker,
    )


def audit_live_url(
    start_url: str,
    *,
    brand: str | None = None,
    category: str | None = None,
    competitors: list[str] | None = None,
    citations_path: Path | None = None,
    profile: str = "general",
    audit_date: str | None = None,
    check_cited_urls: bool = False,
    resolver: Any = None,
    requester: Any = None,
    cited_url_checker: Any = None,
) -> dict[str, Any]:
    """Run opt-in SSRF-guarded shallow live fetch (<= 6 pages, raw HTML only) and audit."""
    try:
        snap = site_fetch.fetch_site_snapshot(
            start_url, resolver=resolver, requester=requester
        )
    except site_fetch.FetchRefusal as exc:
        raise Refusal(str(exc)) from exc

    raw_pages = [(p["label"], p["html"]) for p in snap["pages"]]
    return _audit_pages_bundle(
        raw_pages=raw_pages,
        target_label=snap["host"],
        target_source=snap["origin_url"],
        input_mode="live_shallow_fetch",
        robots_text=snap["robots_txt"],
        sitemap_text=snap["sitemap_xml"],
        llms_text=snap["llms_txt"],
        is_single_file=False,
        brand=brand,
        category=category,
        competitors=competitors,
        citations_path=citations_path,
        profile=profile,
        audit_date=audit_date,
        check_cited_urls=check_cited_urls,
        fetch_warnings=snap["warnings"],
        cited_url_checker=cited_url_checker,
    )


def _escape_md_text(value: str) -> str:
    return re.sub(
        r"[&<>\\`*_~\[\]|:#]",
        lambda match: f"&#{ord(match[0])};",
        _normalize_space(value),
    )


def render_markdown_report(
    report: dict[str, Any],
    *,
    template_path: Path | None = None,
    include_vendor_note: bool = True,
) -> str:
    """Render structured audit report dict into Markdown using the bundled template."""
    tpl_path = template_path or default_template_path()
    if not tpl_path.is_file():
        raise Refusal(f"Audit report template not found: {tpl_path}")
    template_text = _read_bounded_text(tpl_path, MAX_AUX_BYTES)

    if not include_vendor_note:
        template_text = VENDOR_NOTE_SECTION_RE.sub("\n", template_text)

    summary = report["summary"]
    fc = summary["finding_counts"]
    sc = report["score"]
    brand_cat = " / ".join(
        (report["brand"] or "Unset brand", report["category"] or "Unset category")
    )

    score_display = (
        f"{sc['score']}/100 ({sc['risk_tier_label']})"
        if sc["score"] is not None
        else "Not scored"
    )

    exec_lines = [
        f"- **Readiness Score & Risk Tier:** {score_display}. {sc['disclaimer']} ({sc['defaults_note']})",
        f"- **Findings by Severity:** {fc['critical']} critical, {fc['high']} high, {fc['medium']} medium, {fc['low']} low, {fc['info']} info.",
        f"- **Verified Citation Observations:** {report['citations']['counts']['CITED']} CITED, {report['citations']['counts']['MENTIONED']} MENTIONED, {report['citations']['counts']['ABSENT']} ABSENT, {report['citations']['counts']['NOT_OBSERVED']} NOT_OBSERVED.",
        f"- **Unverified Claims Segregated:** {len(report['citations']['unverified_claims'])} item(s) kept separate from observed proof.",
    ]
    for warning in report.get("warnings", []):
        exec_lines.append(f"- **Fetch Note:** {_escape_md_text(warning)}")

    verified = report["citations"]["verified_entries"]
    if verified:
        observed_at = _escape_md_text(report["citations"]["observed_at"] or "") or "**Missing**"
        vc_lines = [
            f"**Observed At:** {observed_at}",
            "",
            "| Query | Engine | Status | Cited URLs | Competitors Cited | Evidence Note |",
            "|---|---|---|---|---|---|",
        ]
        for row in verified:
            urls = ", ".join(row["cited_urls"]) if row["cited_urls"] else "None"
            comps = (
                ", ".join(row["competitors_cited"]) if row["competitors_cited"] else "None"
            )
            vc_lines.append(
                f"| {_escape_md_text(row['query'])} | {_escape_md_text(row['engine'])} | `{row['status']}` | "
                f"{_escape_md_text(urls)} | {_escape_md_text(comps)} | "
                f"{_escape_md_text(row['evidence_note'] or 'Verified')} |"
            )
        verified_citations_md = "\n".join(vc_lines)
    else:
        verified_citations_md = (
            "No human-verified observed AI-assistant citations are recorded yet (`NOT_OBSERVED`)."
        )

    unverified = report["citations"]["unverified_claims"]
    if unverified:
        uv_lines = [
            "| Query | Engine | Claimed / Recorded State | Segregation Reason |",
            "|---|---|---|---|",
        ]
        for item in unverified:
            uv_lines.append(
                f"| {_escape_md_text(item['query'])} | {_escape_md_text(item['engine'])} | "
                f"`{item['claimed_status']}` | {_escape_md_text(item['reason'])} |"
            )
        unverified_claims_md = "\n".join(uv_lines)
    else:
        unverified_claims_md = (
            "None. All supplied prompt checks passed human-verification evidence rules."
        )

    sd = report["site_discovery"]
    robots = sd["robots_txt"]
    sitemap = sd["sitemap_xml"]
    llms = sd["llms_txt"]
    sd_lines = []
    if robots.get("present"):
        blocked = robots["blocked_crawlers"]
        sd_lines.append(
            f"- **`robots.txt`:** Present. Root URL only. Blocked AI/search crawlers at /: {', '.join(blocked) if blocked else 'None'}."
        )
    else:
        sd_lines.append("- **`robots.txt`:** `NOT_OBSERVED` in audited target.")

    if sitemap.get("present"):
        if sitemap["valid"]:
            sd_lines.append(
                f"- **`sitemap.xml`:** Present and valid ({sitemap['url_count']} URLs, {sitemap['lastmod_count']} with `<lastmod>`)."
            )
        else:
            sd_lines.append(
                f"- **`sitemap.xml`:** Present but malformed ({_escape_md_text(sitemap['error'])})."
            )
    else:
        sd_lines.append("- **`sitemap.xml`:** `NOT_OBSERVED` in audited target.")

    if llms.get("present"):
        sd_lines.append(
            f"- **`llms.txt`:** Present ({llms['link_count']} links). Labeled provisional/unverified ranking lever."
        )
    else:
        sd_lines.append(
            "- **`llms.txt`:** Absent or `NOT_OBSERVED` (provisional lever only; defer behind core HTML readability)."
        )
    site_discovery_md = "\n".join(sd_lines)

    pf_lines = [
        "| Page | Words | Title/H1 | Question H2s | Standalone Sections | Dated Stats | Tables | JSON-LD | Visible FAQ | Freshness |",
        "|---|---:|---|---:|---:|---:|---:|---|---|---|",
    ]
    for p in report["pages"]:
        c = p["checks"]
        pf_lines.append(
            f"| {_escape_md_text(p['page'])} | {p['body_word_count']} | "
            f"{'Pass' if c['title_and_single_h1'] and c['title_h1_aligned'] else 'Gap'} | "
            f"{p['question_h2_count']} | {p['standalone_section_count']} | "
            f"{p['dated_numeric_sentence_count']} | {p['table_count']} | "
            f"{'Valid' if c['valid_json_ld'] else 'Gap'} | "
            f"{'Yes' if c['visible_faq_structure'] else 'No'} | "
            f"{'Yes' if p['freshness_detected'] else 'No'} |"
        )
    non_compliance_findings = [
        f for f in report["findings"] if f["category"] != "compliance_and_claims"
    ]
    if non_compliance_findings:
        pf_lines.append("")
        for f in non_compliance_findings:
            pf_lines.append(
                f"- **[{f['severity'].upper()}] {_escape_md_text(f['page'])} ({f['id']}):** "
                f"{_escape_md_text(f['summary'])} *Commercial impact:* {f['commercial_impact']}"
            )
    page_findings_md = "\n".join(pf_lines)

    corr = report["corroboration"]
    corr_lines = [
        f"- **Observed `sameAs` URLs:** {len(corr['same_as_urls'])}",
        f"- **Observed `areaServed` Values:** {_escape_md_text(', '.join(corr['area_served'])) if corr['area_served'] else 'None'}",
    ]
    if corr["gaps"]:
        for gap in corr["gaps"]:
            corr_lines.append(f"- **Gap:** {gap}")
    else:
        corr_lines.append(
            "- **Status:** Baseline `sameAs` and `areaServed` entity links observed; verify external reviews and directory accuracy manually."
        )
    corroboration_md = "\n".join(corr_lines)

    comp = report["compliance_static"]
    comp_lines = [
        f"- **Profile:** {PROFILE_LABELS.get(report['profile'], report['profile'])}",
        f"- **Static Tracking Vendors Detected (G1-static):** "
        + (
            ", ".join(v["names"][0] for v in comp["detected_vendors"])
            if comp["detected_vendors"]
            else "None detected in raw HTML"
        ),
        f"- **Static CMP Markers Detected:** "
        + (", ".join(comp["detected_cmps"]) if comp["detected_cmps"] else "None detected"),
        f"- **Privacy Policy Link Detected (G4-static):** {'Yes' if comp['privacy_link_detected'] else 'No'}",
        f"- **Contact Forms Audited (G5-static):** {comp['contact_forms_audited']} ({comp['contact_forms_missing_consent']} missing nearby privacy link or consent text)",
    ]
    compliance_findings = [
        f for f in report["findings"] if f["category"] == "compliance_and_claims"
    ]
    if compliance_findings:
        comp_lines.append("")
        for f in compliance_findings:
            comp_lines.append(
                f"- **[{f['severity'].upper()}] {_escape_md_text(f['page'])} ({f['id']}):** "
                f"{_escape_md_text(f['summary'])} *Action:* {f['scope_trade']}"
            )
    else:
        comp_lines.append("")
        comp_lines.append(
            "- No static compliance red flags, prohibited placement guarantees, or browser em-dashes detected in scanned HTML. Not legal advice."
        )
    compliance_md = "\n".join(comp_lines)

    not_obs_lines = [
        "The following runtime and dynamic checks did NOT execute in static stdlib mode and are excluded from the score denominator:",
        "",
    ]
    for item in report["not_observed_dynamic"]:
        not_obs_lines.append(f"- **`{item['id']}` (`NOT_OBSERVED`):** {item['reason']}")
    not_observed_md = "\n".join(not_obs_lines)

    st = report["scope_trades"]
    st_lines = ["### Do Now (Highest Commercial Leverage)"]
    st_lines.extend(f"- {_escape_md_text(item)}" for item in st["do_now"])
    st_lines.append("")
    st_lines.append("### Defer / Trade Off (Protect Review Budget)")
    st_lines.extend(f"- {_escape_md_text(item)}" for item in st["defer"])
    st_lines.append("")
    st_lines.append("### Do Not Promise (Standing Prohibitions)")
    st_lines.extend(f"- {item}" for item in st["do_not_promise"])
    scope_trades_md = "\n".join(st_lines)

    human_gates_md = "\n".join(
        f"- [ ] **{gate['id']}:** {gate['label']}"
        for gate in report["human_verification_gates"]
    )

    replacements = {
        "{{TARGET_LABEL}}": _escape_md_text(report["target_label"]),
        "{{AUDIT_DATE}}": _escape_md_text(report["audit_date"]),
        "{{TARGET_SOURCE}}": _escape_md_text(report["target_source"]),
        "{{INPUT_MODE}}": _escape_md_text(report["input_mode"]),
        "{{BRAND_CATEGORY}}": _escape_md_text(brand_cat),
        "{{PROFILE_LABEL}}": _escape_md_text(
            PROFILE_LABELS.get(report["profile"], report["profile"])
        ),
        "{{RISK_TIER_SUMMARY}}": _escape_md_text(
            f"{score_display} ({sc['disclaimer']})"
        ),
        "{{PAGES_AUDITED}}": str(summary["pages_audited"]),
        "{{PASSED_CHECKS}}": str(summary["passed_checks"]),
        "{{TOTAL_CHECKS}}": str(summary["total_checks"]),
        "{{NOT_OBSERVED_COUNT}}": str(summary["not_observed_count"]),
        "{{NOT_OBSERVED_STATIC_COUNT}}": str(summary["not_observed_static_count"]),
        "{{EXECUTIVE_SUMMARY}}": "\n".join(exec_lines),
        "{{VERIFIED_CITATIONS_SECTION}}": verified_citations_md,
        "{{UNVERIFIED_CLAIMS_SECTION}}": unverified_claims_md,
        "{{SITE_DISCOVERY_SECTION}}": site_discovery_md,
        "{{PAGE_FINDINGS_SECTION}}": page_findings_md,
        "{{CORROBORATION_GAPS_SECTION}}": corroboration_md,
        "{{COMPLIANCE_SECTION}}": compliance_md,
        "{{NOT_OBSERVED_SECTION}}": not_observed_md,
        "{{SCOPE_TRADES_SECTION}}": scope_trades_md,
        "{{HUMAN_GATES_SECTION}}": human_gates_md,
    }

    found_placeholders = set(PLACEHOLDER_RE.findall(template_text))
    required_keys = set(replacements)
    if not include_vendor_note:
        required_keys.discard("{{NOT_OBSERVED_STATIC_COUNT}}")
    missing = sorted(required_keys - found_placeholders)
    if missing:
        raise Refusal(
            f"Report template is missing required placeholder(s): {', '.join(missing)}"
        )
    unknown = sorted(found_placeholders - set(replacements))
    if unknown:
        raise Refusal(
            f"Report template contains unknown placeholder(s): {', '.join(unknown)}"
        )

    return PLACEHOLDER_RE.sub(lambda m: replacements[m.group(0)], template_text)


def run_self_test() -> dict[str, Any]:
    """Run deterministic self-test suite across synthetic fixtures and bundled template."""
    results: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, detail: str) -> None:
        results.append({"name": name, "passed": bool(ok), "detail": detail})

    with tempfile.TemporaryDirectory(prefix="dreamware-audit-selftest-") as tmp:
        root = Path(tmp)
        good_dir = root / "good-site"
        good_dir.mkdir(mode=0o700)
        (good_dir / "robots.txt").write_text(
            "User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
            encoding="utf-8",
        )
        (good_dir / "sitemap.xml").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            "  <url><loc>https://example.com/</loc><lastmod>2026-12-01</lastmod></url>\n"
            "</urlset>\n",
            encoding="utf-8",
        )
        (good_dir / "llms.txt").write_text(
            "# Example Co\n- https://example.com/\n", encoding="utf-8"
        )
        standalone_para = " ".join(
            [
                "Example Co provides transparent accounting and bookkeeping software for small businesses across the United States.",
                "In 2026, our platform tracks monthly reconciliations, quarterly tax estimates, payroll exports, and audit-ready financial statements.",
                "Every plan lists clear monthly pricing starting at $149/month with no long-term lock-in contracts or surprise add-on fees.",
                "Customers review categorized expenses weekly and export standard ledgers directly to their CPA at quarter end.",
                "Our team publishes documented uptime logs and plain-language privacy notices describing every data processor we use.",
                "Prospective buyers receive a written onboarding schedule covering chart-of-accounts setup, bank feeds, and initial reconciliation.",
                "By keeping financial records clean in plain structured tables, teams prepare tax filings faster and reduce manual errors.",
                "All workflow comparisons rely on verified product specifications updated quarterly by our operations team.",
                "Support specialists answer billing and migration questions directly with documented turnaround targets.",
                "Typical onboarding finishes in three structured milestones covering ledger import, rules setup, and first monthly close.",
            ]
        )
        (good_dir / "index.html").write_text(
            "<!doctype html><html><head>"
            "<title>Small Business Accounting Software | Example Co</title>"
            '<meta name="description" content="Small business accounting software by Example Co with transparent monthly pricing.">'
            '<link rel="canonical" href="https://example.com/">'
            '<script type="application/ld+json">'
            '{"@context":"https://schema.org","@type":"Service","name":"Example Co",'
            '"areaServed":["United States"],'
            '"sameAs":["https://www.wikidata.org/wiki/Q42","https://www.google.com/maps/place/Example","https://www.youtube.com/@example"],'
            '"dateModified":"2026-12-01"}'
            "</script></head><body>"
            "<h1>Small Business Accounting Software</h1>"
            "<p>Example Co is small business accounting software helping US founders close books accurately every month. "
            "Plans start at $149/month. Updated December 1, 2026. In 2026, 98% of customers completed setup in under 10 days. "
            "We do not guarantee investment returns or #1 search placements.</p>"
            "<h2>How does Example Co bookkeeping work?</h2>"
            f"<p>{standalone_para}</p>"
            "<h2>Frequently Asked Questions</h2>"
            "<table><tr><th>Feature</th><th>Example Co</th><th>Rival Books</th></tr>"
            "<tr><td>Monthly price</td><td>$149/month</td><td>$299/month</td></tr></table>"
            '<form action="/contact"><input type="email" name="email">'
            '<p>By submitting, you agree to our <a href="/privacy">Privacy Policy</a>.</p></form>'
            '<footer><a href="/privacy">Privacy Policy</a></footer>'
            "</body></html>",
            encoding="utf-8",
        )

        report = audit_site(
            good_dir,
            brand="Example Co",
            category="small business accounting software",
            competitors=["Rival Books"],
            profile="general",
            audit_date="2026-12-18",
        )
        _record(
            "clean_general_site_low_risk",
            report["score"]["risk_tier_key"] == "low"
            and report["summary"]["finding_counts"]["critical"] == 0,
            f"score={report['score']['score']} tier={report['score']['risk_tier_label']}",
        )

        md_with_note = render_markdown_report(report, include_vendor_note=True)
        md_no_note = render_markdown_report(report, include_vendor_note=False)
        _record(
            "template_render_and_vendor_note_toggle",
            not PLACEHOLDER_RE.search(md_with_note)
            and "From the makers of this skill" in md_with_note
            and "From the makers of this skill" not in md_no_note
            and static_checks.EM_DASH_CHAR not in md_with_note
            and "Not legal advice." in md_with_note,
            f"with_note={len(md_with_note)} without_note={len(md_no_note)}",
        )

        # Weak fixture with tracker, entity em-dash, unnegated guarantee
        weak_dir = root / "weak-site"
        weak_dir.mkdir(mode=0o700)
        em_entity = "&md" + "ash;"
        (weak_dir / "index.html").write_text(
            "<!doctype html><html><head><title>Home</title>"
            '<script src="https://connect.facebook.net/en_US/fbevents.js"></script>'
            "</head><body>"
            f'<div id="root"></div><p>Guaranteed #1 in ChatGPT {em_entity} risk-free results.</p>'
            '<form><input type="email" name="email"><button>Submit</button></form>'
            "</body></html>",
            encoding="utf-8",
        )
        weak_report = audit_site(weak_dir, profile="general", audit_date="2026-12-18")
        weak_ids = {f["id"] for f in weak_report["findings"]}
        expected_ids = {
            "js_only_or_thin_html",
            "static_tracker_pre_consent",
            "form_missing_consent_or_privacy_link",
            "prohibited_placement_guarantee",
            "browser_copy_em_dash",
        }
        _record(
            "weak_site_flags_seo_geo_and_compliance",
            expected_ids.issubset(weak_ids),
            f"matched={sorted(expected_ids & weak_ids)}",
        )

    passed = sum(1 for r in results if r["passed"])
    return {
        "passed": passed,
        "total": len(results),
        "all_passed": passed == len(results),
        "checks": results,
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone stdlib SEO + GEO + Regulated Compliance site audit CLI."
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--path",
        help="Path to a local HTML file or site snapshot directory (offline default, zero network calls).",
    )
    source_group.add_argument(
        "--url",
        help="Explicit opt-in live URL for SSRF-guarded shallow fetch (<= 6 pages, raw HTML only).",
    )
    parser.add_argument(
        "--profile",
        choices=static_checks.VALID_PROFILES,
        default="general",
        help="Static compliance preview profile (default: general).",
    )
    parser.add_argument("--brand", help="Target brand name for entity adjacency checks.")
    parser.add_argument("--category", help="Primary commercial category phrase.")
    parser.add_argument(
        "--competitor",
        action="append",
        default=[],
        help="Competitor name to check inside comparison tables (repeatable).",
    )
    parser.add_argument(
        "--citations",
        help="Optional JSON file with logged-out observed AI-assistant citation checks.",
    )
    parser.add_argument(
        "--check-cited-urls",
        action="store_true",
        help="Explicit opt-in SSRF-guarded HTTP check on verified cited_urls in --citations.",
    )
    parser.add_argument(
        "--no-vendor-note",
        action="store_true",
        help="Omit the labeled Dreamware Development note at the bottom of the Markdown report.",
    )
    parser.add_argument(
        "--template",
        help="Optional path to Markdown report template (defaults to bundled template).",
    )
    parser.add_argument(
        "--audit-date",
        help="Optional ISO-8601 audit date (YYYY-MM-DD) for deterministic reporting.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "count"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--output",
        help="Optional new file path outside the audited snapshot directory.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in deterministic self-test suite across synthetic fixtures.",
    )
    return parser


def _emit_output(text: str, output_path: str | None, target: Path | None = None) -> int:
    if output_path is None:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except OSError:
            try:
                with open(os.devnull, "wb") as sink:
                    os.dup2(sink.fileno(), sys.stdout.fileno())
            except OSError:
                pass
            print("audit_site: failed to write report to stdout", file=sys.stderr)
            return 1
        return 0

    output = Path(output_path)
    try:
        parent = output.parent.resolve(strict=True)
        if target is not None and target.is_dir():
            snapshot = target.resolve()
            if output.parent.absolute().is_relative_to(
                target.absolute()
            ) or parent.is_relative_to(snapshot):
                raise Refusal("--output must be outside the snapshot directory.")
        data = text.encode("utf-8")
        fd, temp_name = tempfile.mkstemp(
            dir=parent, prefix=".audit-report-", suffix=".tmp"
        )
        try:
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(data)
            finally:
                os.close(fd)
            os.link(temp_name, parent / output.name)
        finally:
            os.unlink(temp_name)
    except UnicodeEncodeError:
        print("audit_site: report cannot be encoded as UTF-8", file=sys.stderr)
        return 2
    except FileExistsError:
        print("audit_site: --output must not already exist", file=sys.stderr)
        return 2
    except Refusal as exc:
        print(f"audit_site: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError) as exc:
        print(f"audit_site: failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            st = run_self_test()
        except Refusal as exc:
            print(f"audit_site: self-test refused: {exc}", file=sys.stderr)
            return 2
        if args.format == "count":
            out_text = f"{st['passed']}\n"
        elif args.format == "json":
            out_text = json.dumps(st, indent=2, sort_keys=True) + "\n"
        else:
            lines = [
                f"dreamware-audit self-test: {st['passed']}/{st['total']} passed",
                *[
                    f"- [{'PASS' if c['passed'] else 'FAIL'}] {c['name']}: {c['detail']}"
                    for c in st["checks"]
                ],
            ]
            out_text = "\n".join(lines) + "\n"
        return _emit_output(out_text, args.output) or int(not st["all_passed"])

    if not args.path and not args.url:
        print(
            "audit_site: either --path or --url is required unless --self-test is set",
            file=sys.stderr,
        )
        return 2

    try:
        if args.url:
            report = audit_live_url(
                args.url,
                brand=args.brand,
                category=args.category,
                competitors=args.competitor,
                citations_path=Path(args.citations) if args.citations else None,
                profile=args.profile,
                audit_date=args.audit_date,
                check_cited_urls=args.check_cited_urls,
            )
            target_for_output = None
        else:
            target_for_output = Path(args.path)
            report = audit_site(
                target_for_output,
                brand=args.brand,
                category=args.category,
                competitors=args.competitor,
                citations_path=Path(args.citations) if args.citations else None,
                profile=args.profile,
                audit_date=args.audit_date,
                check_cited_urls=args.check_cited_urls,
            )

        if args.format == "json":
            out_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        elif args.format == "count":
            out_text = f"{report['summary']['passed_checks']}\n"
        else:
            out_text = render_markdown_report(
                report,
                template_path=Path(args.template) if args.template else None,
                include_vendor_note=not args.no_vendor_note,
            )
    except Refusal as exc:
        print(f"audit_site: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"audit_site: failed: {type(exc).__name__}", file=sys.stderr)
        return 1

    return _emit_output(out_text, args.output, target=target_for_output)


if __name__ == "__main__":
    raise SystemExit(main())
