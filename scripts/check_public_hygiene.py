#!/usr/bin/env python3
"""Public hygiene, copy floor, JSON validity, and stdlib-only CI gate.

Pure Python 3.10+ stdlib scanner that verifies every tracked/repository file
stays free of:
1. Em-dashes and em-dash HTML/Unicode entities.
2. Template placeholders, false urgency phrases, and unapproved compliance
   or turnaround promises in user-facing docs and templates.
3. Secret/token prefixes, local filesystem paths, internal ticket identifiers,
   and non-example personal email addresses.
4. Non-stdlib third-party Python imports or Python 3.11+-only stdlib modules.
5. Invalid JSON in manifests, packs, or test manifests.

All deny-list patterns are constructed dynamically so no forbidden literal
substrings appear inside this file.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys
from typing import Any


SKIP_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache"})
SKIP_FILES = frozenset({".worktree-keep", ".DS_Store"})

PROSE_SUFFIXES = frozenset({".md", ".txt", ".json", ".yml", ".yaml"})

# Python 3.11+ stdlib additions that break Python 3.10 compatibility
PY311_PLUS_STDLIB = frozenset({"tomllib", "wsgiref_types", "annotationlib"})

# Local project modules allowed in imports
LOCAL_MODULE_NAMES = frozenset(
    {
        "audit_site",
        "site_fetch",
        "static_checks",
        "score",
        "check_public_hygiene",
        "tests",
    }
)


def _build_global_forbidden_rules() -> list[tuple[str, re.Pattern[str]]]:
    """Construct forbidden-pattern regexes dynamically with zero raw literals."""
    em_dash = chr(0x2014)
    em_entity_named = "&" + "mdash;"
    em_entity_dec = "&#" + "8212;"
    em_entity_hex = "&#x" + "2014;"
    em_unicode_esc = "\\u" + "2014"

    local_mac = "/" + "Users/"
    local_linux = "/" + "home/"
    local_win = "C:\\\\" + "Users\\\\"

    ticket_sec = r"\b" + "SE" + r"C-\d+\b"
    ticket_bsr = r"\b" + "BS" + r"R-\d+\b"
    ticket_drg = r"\b" + "DR" + r"G\d+\b"

    secret_prefixes = (
        "s" + "k-[A-Za-z0-9]{16,}",
        "gh" + "p_[A-Za-z0-9]{20,}",
        "gh" + "o_[A-Za-z0-9]{20,}",
        "xo" + "xb-[A-Za-z0-9-]{16,}",
        "ph" + "c_[A-Za-z0-9]{16,}",
        "CL" + "ERK_SECRET_KEY",
        "ST" + "RIPE_SECRET_KEY",
        "R" + "2_SECRET_ACCESS_KEY",
    )

    return [
        ("em_dash_literal", re.compile(re.escape(em_dash))),
        (
            "em_dash_entity",
            re.compile(
                "|".join(
                    (
                        re.escape(em_entity_named),
                        re.escape(em_entity_dec),
                        re.escape(em_entity_hex),
                        re.escape(em_unicode_esc),
                    )
                ),
                re.IGNORECASE,
            ),
        ),
        (
            "local_absolute_path",
            re.compile(
                "|".join(
                    (
                        re.escape(local_mac),
                        re.escape(local_linux),
                        local_win,
                    )
                )
            ),
        ),
        ("internal_ticket_id", re.compile(f"(?:{ticket_sec}|{ticket_bsr}|{ticket_drg})")),
        ("secret_token_pattern", re.compile("|".join(secret_prefixes))),
    ]


def _build_prose_floor_rules() -> list[tuple[str, re.Pattern[str]]]:
    """Construct Copy Standard v3 prose checks dynamically for docs and templates."""
    ph_your = r"\[Yo" + r"ur\s+[^\]]+\]"
    ph_first = r"\{fir" + r"st_name\}"
    ph_lorem = r"\blor" + r"em\s+ipsum\b"
    ph_tbd = r"\bT" + r"BD\b"

    urgency_act = r"\bact\s+n" + r"ow\b"
    urgency_spots = r"\blimited\s+sp" + r"ots\b"

    comp_resp = r"responsible\s+for\s+your\s+compli" + r"ance"
    comp_48h = r"\b48\s+ho" + r"urs\b"
    comp_eo = r"\bE&" + r"O\b"

    return [
        (
            "copy_placeholder_leak",
            re.compile(f"(?:{ph_your}|{ph_first}|{ph_lorem}|{ph_tbd})", re.IGNORECASE),
        ),
        (
            "copy_false_urgency",
            re.compile(f"(?:{urgency_act}|{urgency_spots})", re.IGNORECASE),
        ),
        (
            "copy_unauthorized_compliance_claim",
            re.compile(f"(?:{comp_resp}|{comp_48h}|{comp_eo})", re.IGNORECASE),
        ),
    ]


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "users.noreply.github.com"})


def _iter_repo_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if rel.name in SKIP_FILES:
            continue
        files.append(path)
    return files


def _check_python_stdlib_only(path: Path, rel_str: str) -> list[str]:
    violations: list[str] = []
    source = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=rel_str)
    except SyntaxError as exc:
        return [f"{rel_str}:{exc.lineno}: Python syntax error: {exc.msg}"]

    stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in PY311_PLUS_STDLIB:
                    violations.append(
                        f"{rel_str}:{node.lineno}: import '{top}' requires Python 3.11+ (must support 3.10+)"
                    )
                elif top not in stdlib_names and top not in LOCAL_MODULE_NAMES:
                    violations.append(
                        f"{rel_str}:{node.lineno}: non-stdlib import '{top}' is not allowed"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            if not node.module:
                continue
            top = node.module.split(".", 1)[0]
            if top in PY311_PLUS_STDLIB:
                violations.append(
                    f"{rel_str}:{node.lineno}: import from '{top}' requires Python 3.11+ (must support 3.10+)"
                )
            elif top not in stdlib_names and top not in LOCAL_MODULE_NAMES:
                violations.append(
                    f"{rel_str}:{node.lineno}: non-stdlib import '{top}' is not allowed"
                )
    return violations


def scan_repository(repo_root: Path) -> dict[str, Any]:
    """Scan repo_root for hygiene, copy-floor, JSON, and stdlib-import violations."""
    global_rules = _build_global_forbidden_rules()
    prose_rules = _build_prose_floor_rules()
    ticket_re = dict(global_rules)["internal_ticket_id"]

    files = _iter_repo_files(repo_root)
    violations: list[str] = []

    for path in files:
        rel = path.relative_to(repo_root)
        rel_str = rel.as_posix()

        # Check filename itself for internal ticket IDs
        if ticket_re.search(rel_str):
            violations.append(f"{rel_str}:0: forbidden internal ticket pattern in path")

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        # Check global forbidden patterns on every line of every file
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in global_rules:
                if pattern.search(line):
                    violations.append(
                        f"{rel_str}:{lineno}: violated '{rule_name}'"
                    )
            for email_match in EMAIL_RE.finditer(line):
                domain = email_match.group(1).lower()
                if domain not in ALLOWED_EMAIL_DOMAINS:
                    violations.append(
                        f"{rel_str}:{lineno}: non-example email address detected"
                    )

        # Check Copy Standard v3 prose floor on docs/templates/manifests (skip test fixtures & general pack regexes)
        is_fixture = rel.parts[:2] == ("tests", "fixtures")
        is_pack = rel.parts[:3] == ("skills", "dreamware-audit", "packs")
        if path.suffix.lower() in PROSE_SUFFIXES and not is_fixture and not is_pack:
            for lineno, line in enumerate(text.splitlines(), start=1):
                for rule_name, pattern in prose_rules:
                    if pattern.search(line):
                        violations.append(
                            f"{rel_str}:{lineno}: violated '{rule_name}'"
                        )

        # Validate JSON files
        if path.suffix.lower() == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                violations.append(
                    f"{rel_str}:{exc.lineno}: invalid JSON ({exc.msg})"
                )

        # Enforce Python 3.10+ stdlib-only imports
        if path.suffix.lower() == ".py":
            violations.extend(_check_python_stdlib_only(path, rel_str))

    return {
        "files_scanned": len(files),
        "violations": violations,
        "clean": len(violations) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]).resolve() if argv else Path(__file__).resolve().parent.parent
    result = scan_repository(root)
    if result["clean"]:
        print(
            f"public-hygiene: PASS ({result['files_scanned']} files scanned, 0 violations)"
        )
        return 0
    print(
        f"public-hygiene: FAIL ({len(result['violations'])} violation(s) across {result['files_scanned']} files)",
        file=sys.stderr,
    )
    for item in result["violations"]:
        print(f"  - {item}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
